// Package netguard keeps outbound upstream connections (RDAP, WHOIS, IANA
// bootstrap) away from addresses no public registry uses.
//
// The upstream hosts come from trusted tables, but what they resolve to and
// where an RDAP server redirects are not under this service's control: a
// compromised or misconfigured registry, a poisoned resolver or a hostile
// redirect could otherwise point a query at loopback, a private network or a
// cloud metadata endpoint. The check runs in the dialer's Control hook, on
// the address actually being connected to after resolution, so it also holds
// against DNS rebinding.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/idna"
)

// ErrBlockedAddress is returned when an upstream connection or redirect
// targets an address this package refuses.
var ErrBlockedAddress = errors.New("upstream address not allowed")

// maxRedirects bounds how many redirects an upstream request follows. RDAP
// servers redirect rarely and briefly; Go's default of 10 is more rope than
// any legitimate chain needs.
const maxRedirects = 5

// allowPrivate disables the address check. Only tests set it, to talk to
// local httptest and TCP servers.
var allowPrivate atomic.Bool

// SetAllowPrivateForTesting turns the address check off (true) or back on.
// It exists for tests that run upstream stand-ins on loopback; production
// code never calls it.
func SetAllowPrivateForTesting(allow bool) {
	allowPrivate.Store(allow)
}

// notGlobal lists the blocks IANA's special-purpose address registries
// (iana-ipv4-special-registry and iana-ipv6-special-registry, as published
// on 2026-12-20) mark as not globally reachable: no public registry can be
// at any of them. That covers the cloud metadata endpoints too: the usual
// 169.254.169.254 and Tencent's 169.254.0.23 are link-local, AWS's
// fd00:ec2::254 is unique local, and Alibaba's 100.100.100.200 is in the
// shared address space. Multicast is refused separately; the IPv4-mapped block
// (::ffff:0:0/96) is judged as the IPv4 address it maps, and the blocks that
// embed an IPv4 address by the address they reach (see embeddedIPv4).
//
// Two deprecated blocks are refused although the registries do not mark them:
// 192.88.99.0/24 is listed without a reachability value, and fec0::/10 is not
// listed at all. Neither is in public use any more, but a private network may
// still route them.
var notGlobal = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("10.0.0.0/8"),      // private use
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space: CGNAT, Tailscale, Alibaba Cloud services
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link local
	netip.MustParsePrefix("172.16.0.0/12"),   // private use
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast, includes 6a44 (192.88.99.2)
	netip.MustParsePrefix("192.168.0.0/16"),  // private use
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and the limited broadcast address
	netip.MustParsePrefix("::/128"),          // unspecified
	netip.MustParsePrefix("::1/128"),         // loopback
	netip.MustParsePrefix("100::/64"),        // discard only
	netip.MustParsePrefix("100:0:0:1::/64"),  // dummy prefix
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments (Teredo, benchmarking, ...)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("3fff::/20"),       // documentation
	netip.MustParsePrefix("5f00::/16"),       // SRv6 SIDs
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local unicast
	netip.MustParsePrefix("fec0::/10"),       // deprecated site local
}

// globalInside lists the more specific blocks the registries mark as
// globally reachable inside a notGlobal block, such as anycast services.
var globalInside = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.9/32"),    // Port Control Protocol anycast
	netip.MustParsePrefix("192.0.0.10/32"),   // TURN anycast
	netip.MustParsePrefix("2001:1::1/128"),   // Port Control Protocol anycast
	netip.MustParsePrefix("2001:1::2/128"),   // TURN anycast
	netip.MustParsePrefix("2001:1::3/128"),   // DNS-SD SRP anycast
	netip.MustParsePrefix("2001:3::/32"),     // AMT
	netip.MustParsePrefix("2001:4:112::/48"), // AS112-v6
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2
	netip.MustParsePrefix("2001:30::/28"),    // drone remote ID (DETs)
}

// fakeIPRanges are not globally reachable either, but are deliberately
// allowed: the fake-IP DNS modes of common proxy tools resolve every name
// into 198.18.0.0/15 (benchmarking) by default (Clash and mihomo
// 198.18.0.1/16, Surge, sing-box, Xray's FakeDNS), and refusing it would
// break such deployments outright.
var fakeIPRanges = []netip.Prefix{
	netip.MustParsePrefix("198.18.0.0/15"),
}

// The NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215) is not globally
// reachable either, but is left alone: an operator takes its translation
// prefix from it with any of the lengths RFC 6052 section 2.2 allows (/48,
// /56, /64, /96), each placing the IPv4 address elsewhere. Without knowing
// which one the local gateway uses, the IPv4 destination can't be read
// reliably, and refusing the block would cut IPv6-only hosts behind such a
// gateway off from every registry.

var (
	// nat64WellKnown is the NAT64 Well-Known Prefix (RFC 6052), always used
	// as a /96 with the IPv4 address in the last 32 bits.
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	// sixToFour is the 6to4 prefix (RFC 3056): 2002:a.b.c.d::/48 is the
	// IPv6 network of the 6to4 site at IPv4 address a.b.c.d.
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 returns the IPv4 address that traffic to a actually reaches
// when a is in a block that embeds one at a fixed position. A NAT64 gateway
// translates 64:ff9b::a.b.c.d to a.b.c.d; a 6to4 address is delivered to
// the IPv4 address in bits 16-47.
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case nat64WellKnown.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// blocked reports whether a is an address no public registry is reachable
// at: one IANA lists as not globally reachable (except the fake-IP range), or
// multicast. Addresses that embed an IPv4 address (IPv4-mapped, the NAT64
// Well-Known Prefix, 6to4) are judged by the IPv4 address they reach, so the
// prefixes as such stay usable: IPv6-only hosts behind NAT64 reach every
// public IPv4 registry through them.
func blocked(a netip.Addr) bool {
	// Prefix.Contains never matches an address with a zone; the zone only
	// says which interface a link-local address is on.
	a = a.WithZone("").Unmap()
	if v4, ok := embeddedIPv4(a); ok {
		a = v4
	}
	if a.IsMulticast() {
		return true
	}
	if containsAny(fakeIPRanges, a) || containsAny(globalInside, a) {
		return false
	}
	return containsAny(notGlobal, a)
}

func containsAny(prefixes []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Control is a net.Dialer Control hook refusing connections to blocked
// addresses. address is the resolved "ip:port" being dialed.
func Control(_, address string, _ syscall.RawConn) error {
	if allowPrivate.Load() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrBlockedAddress, address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrBlockedAddress, address, err)
	}
	if blocked(addr) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
	}
	return nil
}

// CheckRedirect is an http.Client CheckRedirect policy for upstream
// requests: at most maxRedirects hops, never from https down to http, and
// never to a host that names a blocked address (see checkHost). Hostnames are
// checked at dial time by Control; a proxied client, whose target the proxy
// resolves, gets only the check here.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	// Compare with the hop being redirected from, not the first request: a
	// chain that starts on http, reaches https and then drops back to http is
	// a downgrade too.
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect from https to %s://%s", req.URL.Scheme, req.URL.Host)
	}
	if allowPrivate.Load() {
		return nil
	}
	if err := checkHost(req.URL.Hostname()); err != nil {
		return fmt.Errorf("redirect refused: %w", err)
	}
	return nil
}

// localSuffixes are the endings of names that only exist on the local machine
// or network.
var localSuffixes = []string{".localhost", ".local", ".internal"}

// checkHost refuses a URL host that is a blocked address in any spelling a
// resolver accepts, or a name that only has a local meaning: one without a dot
// ("localhost", a neighbour's host name) or under a local suffix.
func checkHost(host string) error {
	// net/http maps a non-ASCII host this way before using it, and full-width
	// digits come out as ASCII ones.
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")

	addr, err := netip.ParseAddr(host)
	if err != nil && lastLabelIsNumber(host) {
		// Not a name: no top-level domain is a number.
		var ok bool
		if addr, ok = parseLooseIPv4(host); !ok {
			return fmt.Errorf("%w: %.120q", ErrBlockedAddress, host)
		}
		err = nil
	}
	if err == nil {
		if blocked(addr) {
			return fmt.Errorf("%w: %.120s", ErrBlockedAddress, addr)
		}
		return nil
	}
	if !strings.Contains(host, ".") ||
		slices.ContainsFunc(localSuffixes, func(s string) bool { return strings.HasSuffix(host, s) }) {
		return fmt.Errorf("%w: %.120q", ErrBlockedAddress, host)
	}
	return nil
}

// lastLabelIsNumber reports whether host ends in a label that is a decimal or
// hexadecimal number, which makes resolvers read the whole as an IPv4 address.
func lastLabelIsNumber(host string) bool {
	last := host[strings.LastIndex(host, ".")+1:]
	digits, hex := strings.CutPrefix(last, "0x")
	if hex {
		return strings.Trim(digits, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

// parseLooseIPv4 reads the IPv4 spellings of inet_aton, which many resolvers
// accept: one to four parts, each decimal, octal (leading 0) or hexadecimal
// (leading 0x), the last one filling the remaining bytes. 127.0.0.1 can be
// written 2130706433, 0x7f.1 or 0177.0.0.1.
func parseLooseIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		bits := 8
		if i == len(parts)-1 {
			bits = 8 * (5 - len(parts))
		}
		if n >= 1<<bits {
			return netip.Addr{}, false
		}
		v = v<<bits | n
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}
