package rdap

import "testing"

// FuzzParseRDAPResponse checks that no response body, however malformed, makes
// a parser panic. The results are not checked: most inputs are rightly errors.
func FuzzParseRDAPResponse(f *testing.F) {
	// The queries below name the objects these describe: a parser rejects a
	// response about anything else before reading the rest of it.
	const sampleIPv6 = `{"objectClassName": "ip network", "handle": "NET6", "startAddress": "2001:db8::", "endAddress": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "cidr0_cidrs": [{"v6prefix": "2001:db8::", "length": 32}]}`
	for _, s := range []string{sampleDomain, sampleIP, sampleIPv6, sampleASN, `{}`, `null`, `[]`} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, response string) {
		_, _ = ParseRDAPResponseforDomain(response, "xn--mller-kva.example")
		_, _ = ParseRDAPResponseforIP(response, "192.0.2.1")
		_, _ = ParseRDAPResponseforIP(response, "2001:db8::/32")
		_, _ = ParseRDAPResponseforASN(response, 64496)
	})
}
