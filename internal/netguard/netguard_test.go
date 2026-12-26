package netguard

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

func TestBlocked(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":        true,
		"::1":              true,
		"fec0::1":          true,
		"feff:ffff::1":     true,
		"192.88.99.1":      true,
		"192.88.98.255":    false,
		"192.88.100.0":     false,
		"10.1.2.3":         true,
		"172.16.0.1":       true,
		"192.168.1.1":      true,
		"fd00::1":          true, // ULA
		"169.254.169.254":  true, // cloud metadata
		"fe80::1":          true,
		"224.0.0.1":        true,
		"ff02::1":          true,
		"0.0.0.0":          true,
		"::":               true,
		"::ffff:127.0.0.1": true, // IPv4-mapped loopback
		"8.8.8.8":          false,
		"2001:4860::8888":  false,
		"100.64.0.1":       true,  // shared address space (CGNAT) …
		"100.100.100.100":  true,  // … Tailscale's MagicDNS …
		"100.100.100.200":  true,  // … and Alibaba Cloud's metadata endpoint
		"169.254.0.23":     true,  // Tencent Cloud metadata
		"fd00:ec2::254":    true,  // AWS IPv6 metadata
		"198.18.0.1":       false, // default fake-IP range of Clash/mihomo, Surge, sing-box
		// NAT64 (64:ff9b::/96) is judged by the IPv4 address it reaches.
		"64:ff9b::a00:1":     true,  // 10.0.0.1
		"64:ff9b::7f00:1":    true,  // 127.0.0.1
		"64:ff9b::a9fe:a9fe": true,  // 169.254.169.254
		"64:ff9b::6464:64c8": true,  // 100.100.100.200
		"64:ff9b::808:808":   false, // 8.8.8.8: NAT64 to the public internet keeps working
		"64:ff9b::6440:1":    true,  // 100.64.0.1
		"64:ff9b::c612:1":    false, // 198.18.0.1
		// The rest of IANA's not-globally-reachable blocks.
		"0.1.2.3":         true,  // "this network"
		"192.0.0.8":       true,  // IETF protocol assignments
		"192.0.2.1":       true,  // documentation
		"198.51.100.1":    true,  // documentation
		"203.0.113.255":   true,  // documentation
		"240.0.0.1":       true,  // reserved
		"255.255.255.255": true,  // limited broadcast
		"100::1":          true,  // discard only
		"2001:db8::1":     true,  // documentation
		"3fff::1":         true,  // documentation
		"5f00::1":         true,  // SRv6 SIDs
		"2001::1":         true,  // Teredo
		"2001:2::1":       true,  // benchmarking
		"198.19.255.255":  false, // benchmarking, but a fake-IP range
		// Globally reachable blocks inside those stay allowed.
		"192.0.0.9":     false, // PCP anycast
		"2001:4:112::1": false, // AS112-v6
		"2001:20::1":    false, // ORCHIDv2
		// The NAT64 local-use prefix is left alone: its IPv4 layout depends
		// on the gateway's prefix length. Here a /56 one reaching 8.8.8.8,
		// whose last 32 bits read as 0.0.0.0.
		"64:ff9b:1:108:8:808::": false,
		// 6to4 is judged by the IPv4 address it reaches.
		"2002:a00:1::1":   true,  // 6to4 site 10.0.0.1
		"2002:7f00:1::1":  true,  // 6to4 site 127.0.0.1
		"2002:808:808::1": false, // 6to4 site 8.8.8.8
		"fe80::1%eth0":    true,  // a zone doesn't hide a link-local address
	}
	for s, want := range cases {
		if got := blocked(netip.MustParseAddr(s)); got != want {
			t.Errorf("blocked(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestControl(t *testing.T) {
	SetAllowPrivateForTesting(false)
	for _, addr := range []string{"127.0.0.1:443", "[::1]:43", "[fe80::1%eth0]:443", "169.254.169.254:80"} {
		if err := Control("tcp", addr, nil); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("Control(%s) = %v, want ErrBlockedAddress", addr, err)
		}
	}
	if err := Control("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("Control(public) = %v, want nil", err)
	}
	if err := Control("tcp", "not-an-address", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("Control(garbage) = %v, want ErrBlockedAddress", err)
	}
	if err := Control("tcp", "example.com:443", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("Control(unresolved host) = %v, want ErrBlockedAddress", err)
	}

	SetAllowPrivateForTesting(true)
	defer SetAllowPrivateForTesting(false)
	if err := Control("tcp", "127.0.0.1:443", nil); err != nil {
		t.Errorf("Control with the test allowance = %v, want nil", err)
	}
}

func TestCheckRedirect(t *testing.T) {
	SetAllowPrivateForTesting(false)
	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	httpsVia := []*http.Request{req("https://rdap.example/domain/x")}
	httpVia := []*http.Request{req("http://rdap.example/domain/x")}

	if err := CheckRedirect(req("https://rdap2.example/domain/x"), httpsVia); err != nil {
		t.Errorf("https→https = %v, want allowed", err)
	}
	if err := CheckRedirect(req("http://rdap2.example/domain/x"), httpVia); err != nil {
		t.Errorf("http→http = %v, want allowed (some registries only serve http)", err)
	}
	if err := CheckRedirect(req("http://rdap2.example/domain/x"), httpsVia); err == nil {
		t.Error("https→http downgrade must be refused")
	}
	upgraded := []*http.Request{req("http://rdap.example/domain/x"), req("https://rdap.example/domain/x")}
	if err := CheckRedirect(req("http://rdap2.example/domain/x"), upgraded); err == nil {
		t.Error("http→https→http must be refused as a downgrade")
	}
	if err := CheckRedirect(req("https://169.254.169.254/latest"), httpsVia); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("redirect to metadata IP = %v, want ErrBlockedAddress", err)
	}
	if err := CheckRedirect(req("https://[::1]/x"), httpsVia); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("redirect to loopback = %v, want ErrBlockedAddress", err)
	}

	long := make([]*http.Request, maxRedirects)
	for i := range long {
		long[i] = req("https://rdap.example/domain/x")
	}
	if err := CheckRedirect(req("https://rdap.example/domain/x"), long); err == nil {
		t.Errorf("redirect #%d must be refused", maxRedirects+1)
	}

	SetAllowPrivateForTesting(true)
	defer SetAllowPrivateForTesting(false)
	if err := CheckRedirect(req("https://127.0.0.1/x"), httpsVia); err != nil {
		t.Errorf("redirect to loopback with the test allowance = %v, want nil", err)
	}
}

func TestCheckHost(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.0.0.1.", "2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "127.1", "10.1", "0xa9.0xfe.0xa9fe",
		"１２７.0.0.1", "::1", "fe80::1%eth0", "169.254.169.254",
		"localhost", "LOCALHOST.", "foo.localhost", "redis", "nas.local", "metadata.google.internal", "",
		"1.2.3.4.5", "256.1.1.1", "1.2.3.256", "4294967296", "example.0x", "example.08", // numbers, but no address
	}
	for _, host := range refused {
		if err := checkHost(host); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("checkHost(%q) = %v, want ErrBlockedAddress", host, err)
		}
	}
	allowed := []string{
		"rdap.example.com", "rdap.example.com.", "1.1.1.1", "16843009", "2606:4700:4700::1111",
		"198.18.0.5", "rdap.nic.xn--fiqs8s", "127.0.0.1.example.com", "local.example", "bücher.example",
	}
	for _, host := range allowed {
		if err := checkHost(host); err != nil {
			t.Errorf("checkHost(%q) = %v, want nil", host, err)
		}
	}
}
