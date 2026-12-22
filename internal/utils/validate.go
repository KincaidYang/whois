package utils

import (
	"net"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

// Pre-compiled regular expressions shared by the HTTP and MCP entry points so
// both validate input identically.
var (
	asnRegex = regexp.MustCompile(`^(?i)(as|asn)?\d+$`)
	// domainRegex is matched against the ASCII/punycode form (see IsDomain), so
	// the final label may be either an alphabetic TLD or a punycode TLD such as
	// "xn--fiqs8s" (.中国), which contains digits and hyphens.
	domainRegex = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{1,59})$`)
)

// idnaProfile is the one IDNA conversion every domain goes through, so that
// equivalent spellings of a name share a cache entry and an upstream query:
// UTS #46 lookup mapping (case folding, NFC, full-width letters and the
// ideographic full stop "。" mapped to ASCII), the bidi rule, and the DNS
// length limits (no empty label, labels up to 63 octets, names up to 253).
// The hyphen check is off: it refuses "--" in the third and fourth position
// of any label, and real hostnames such as r3---sn-….googlevideo.com have
// one; domainRegex still refuses a leading or trailing hyphen.
var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.VerifyDNSLength(true),
	idna.CheckHyphens(false),
)

// DomainToASCII returns the canonical ASCII form of a domain name: lowercase,
// A-labels for IDNs. It is idempotent, so a name already in that form comes
// back unchanged. A trailing dot, the fully qualified spelling of the same
// name, is dropped.
func DomainToASCII(name string) (string, error) {
	// The last three are the characters UTS #46 maps to a dot.
	for _, dot := range []string{".", "\u3002", "\uff0e", "\uff61"} {
		if trimmed, ok := strings.CutSuffix(name, dot); ok {
			name = trimmed
			break
		}
	}
	return idnaProfile.ToASCII(name)
}

// IsASN reports whether the given resource is an Autonomous System Number (ASN).
func IsASN(resource string) bool {
	return asnRegex.MatchString(resource)
}

// Resource kinds reported by ClassifyResource. The values double as the "type"
// label on request metrics and as the resource type the RFC 9082-style typed
// paths require, so they must stay stable.
const (
	KindDomain  = "domain"
	KindIP      = "ip"
	KindASN     = "asn"
	KindUnknown = "unknown"
)

// ClassifyResource reports which kind of resource s names, along with the
// canonical form the query should use. It is the single entry-point
// classifier: the HTTP handler, the batch endpoint and the MCP tool all route
// through it so they agree on what a query string means.
//
// IP addresses and prefixes are canonicalized ("2001:0db8:0:0:0:0:0:1" →
// "2001:db8::1", "192.0.2.5/24" → "192.0.2.0/24"), so equivalent spellings of
// one resource share a cache entry and one upstream query instead of one per
// spelling. Masking the host bits off a prefix also matches RFC 9082, which
// defines the ip query as the network rather than an address inside it.
// Domains are returned in their canonical ASCII form (see DomainToASCII):
// "müller.de" spelled with a precomposed ü or with u and a combining
// diaeresis, or "例子。中国" with an ideographic full stop, are one name.
// HandleDomain then reduces the name to its registrable domain. ASNs are
// returned unchanged: HandleASN reduces them to their digits.
func ClassifyResource(s string) (kind, canonical string) {
	if ip := net.ParseIP(s); ip != nil {
		return KindIP, ip.String()
	}
	if _, ipNet, err := net.ParseCIDR(s); err == nil {
		return KindIP, ipNet.String()
	}
	if IsASN(s) {
		return KindASN, s
	}
	if ascii, ok := domainASCII(s); ok {
		return KindDomain, ascii
	}
	return KindUnknown, s
}

// IsDomain reports whether the given resource is a valid domain name.
// IDN (Unicode) domains such as "müller.de" or "例子.cn" are accepted: they
// are validated in their ASCII form, as ClassifyResource returns them.
func IsDomain(resource string) bool {
	_, ok := domainASCII(resource)
	return ok
}

// domainASCII converts name with DomainToASCII and reports whether the result
// is a valid domain name. idnaProfile enforces the DNS length limits.
func domainASCII(name string) (string, bool) {
	ascii, err := DomainToASCII(name)
	if err != nil || !domainRegex.MatchString(ascii) {
		return "", false
	}
	return ascii, true
}
