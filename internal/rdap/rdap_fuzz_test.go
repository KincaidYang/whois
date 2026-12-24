package rdap

import "testing"

// FuzzParseRDAPResponse checks that no response body, however malformed, makes
// a parser panic. The results are not checked: most inputs are rightly errors.
func FuzzParseRDAPResponse(f *testing.F) {
	for _, s := range []string{sampleDomain, sampleIP, sampleASN, `{}`, `null`, `[]`} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, response string) {
		_, _ = ParseRDAPResponseforDomain(response, "example.com")
		_, _ = ParseRDAPResponseforIP(response, "192.0.2.1")
		_, _ = ParseRDAPResponseforIP(response, "2001:db8::/32")
		_, _ = ParseRDAPResponseforASN(response, 64496)
	})
}
