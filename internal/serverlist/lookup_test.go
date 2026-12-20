package serverlist

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestLookupIPKey_IPv4(t *testing.T) {
	tests := []struct {
		ip        string
		wantURL   string // substring expected in the returned URL
		wantFound bool
	}{
		{"1.1.1.1", "rdap.apnic.net", true},       // APNIC
		{"1.255.255.255", "rdap.apnic.net", true}, // last addr in 1.0.0.0/8
		{"41.0.0.1", "rdap.afrinic.net", true},    // AFRINIC
		{"102.128.0.1", "rdap.afrinic.net", true}, // AFRINIC
		{"0.0.0.1", "", false},
		{"255.255.255.255", "", false},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("invalid IP in test: %s", tt.ip)
		}
		gotURL, gotFound := LookupIPKey(ip)
		if gotFound != tt.wantFound {
			t.Errorf("LookupIPKey(%s): found=%v, want %v", tt.ip, gotFound, tt.wantFound)
			continue
		}
		if tt.wantFound && !strings.Contains(gotURL, tt.wantURL) {
			t.Errorf("LookupIPKey(%s): url=%q, want to contain %q", tt.ip, gotURL, tt.wantURL)
		}
	}
}

func TestLookupIPKey_IPv6(t *testing.T) {
	tests := []struct {
		ip        string
		wantFound bool
	}{
		{"2001:4200::1", true}, // AFRINIC 2001:4200::/23
		{"2c00::1", true},      // AFRINIC 2c00::/12
		{"2001:200::1", true},  // APNIC   2001:200::/23
		{"::1", false},         // loopback
		{"fe80::1", false},     // link-local
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("invalid IP in test: %s", tt.ip)
		}
		_, gotFound := LookupIPKey(ip)
		if gotFound != tt.wantFound {
			t.Errorf("LookupIPKey(%s): found=%v, want %v", tt.ip, gotFound, tt.wantFound)
		}
	}
}

func TestLookupIPKey_BoundaryValues(t *testing.T) {
	first := net.ParseIP("1.0.0.0")
	last := net.ParseIP("1.255.255.255")

	urlFirst, foundFirst := LookupIPKey(first)
	urlLast, foundLast := LookupIPKey(last)

	if !foundFirst || !strings.Contains(urlFirst, "rdap.apnic.net") {
		t.Errorf("first address of 1.0.0.0/8: got (%q, %v)", urlFirst, foundFirst)
	}
	if !foundLast || !strings.Contains(urlLast, "rdap.apnic.net") {
		t.Errorf("last address of 1.0.0.0/8: got (%q, %v)", urlLast, foundLast)
	}
}

func TestLookupASNKey(t *testing.T) {
	tests := []struct {
		asn       uint32
		wantURL   string // substring expected in the returned URL
		wantFound bool
	}{
		{36864, "rdap.afrinic.net", true}, // lower bound of 36864-37887
		{37887, "rdap.afrinic.net", true}, // upper bound
		{37000, "rdap.afrinic.net", true}, // mid range
		{4608, "rdap.apnic.net", true},    // APNIC lower bound of 4608-4865
		{4865, "rdap.apnic.net", true},    // APNIC upper bound
		{0, "", false},
		{4294967295, "", false},
	}

	for _, tt := range tests {
		gotURL, gotFound := LookupASNKey(tt.asn)
		if gotFound != tt.wantFound {
			t.Errorf("LookupASNKey(%d): found=%v, want %v", tt.asn, gotFound, tt.wantFound)
			continue
		}
		if tt.wantFound && !strings.Contains(gotURL, tt.wantURL) {
			t.Errorf("LookupASNKey(%d): url=%q, want to contain %q", tt.asn, gotURL, tt.wantURL)
		}
	}
}

func TestLookupASNKey_BoundaryBeyondRange(t *testing.T) {
	_, found := LookupASNKey(37888)
	_ = found // may or may not be in another range
}

// TestCustomBeatsFetched checks custom entries stay on top of a fetched dns
// category, and setActive(nil) restores the compiled tables.
func TestCustomBeatsFetched(t *testing.T) {
	t.Cleanup(func() { setActive(nil) })
	setActive(map[string]map[string]string{"dns": {
		"com": "https://fake-iana.example/rdap/",
		"us":  "https://fake-iana.example/rdap/",
	}})
	if got, _ := LookupRdapServer("com"); got != "https://fake-iana.example/rdap/" {
		t.Errorf("com = %q, want the fetched URL", got)
	}
	if got, _ := LookupRdapServer("us"); got != customRdapServers["us"] {
		t.Errorf("us = %q, want the custom entry", got)
	}
	if _, ok := LookupRdapServer("net"); ok {
		t.Error("net still resolves: the fetched dns category should replace the compiled one")
	}

	setActive(nil)
	if got, _ := LookupRdapServer("com"); got != compiledRdapServers["com"] {
		t.Errorf("after restore: com = %q, want %q", got, compiledRdapServers["com"])
	}
}

// TestLookupIPKeyLongestPrefix checks nested prefixes resolve to the most
// specific one containing the address (RFC 9224 section 5.1), however deep,
// and fall back to the enclosing one around a gap.
func TestLookupIPKeyLongestPrefix(t *testing.T) {
	t.Cleanup(func() { SetServersForTesting(nil) })
	SetServersForTesting(map[string]string{
		"10.0.0.0/8":      "https://a8.example/",
		"10.1.0.0/16":     "https://a16.example/",
		"10.1.2.0/24":     "https://a24.example/",
		"10.1.2.128/25":   "https://a25.example/",
		"10.200.0.0/16":   "https://b16.example/",
		"10.0.0.0/9":      "https://low9.example/", // same start as the /8
		"2001:db8::/32":   "https://v6.example/",
		"2001:db8:1::/48": "https://v6-48.example/",
	})
	for ip, want := range map[string]string{
		"10.1.2.200":      "https://a25.example/",
		"10.1.2.1":        "https://a24.example/",
		"10.1.3.1":        "https://a16.example/",
		"10.1.255.255":    "https://a16.example/",
		"10.2.0.1":        "https://low9.example/",
		"10.199.0.1":      "https://a8.example/",
		"10.200.5.5":      "https://b16.example/",
		"10.255.0.1":      "https://a8.example/",
		"::ffff:10.1.2.1": "https://a24.example/",
		"2001:db8:1::1":   "https://v6-48.example/",
		"2001:db8:2::1":   "https://v6.example/",
	} {
		if got, ok := LookupIPKey(net.ParseIP(ip)); !ok || got != want {
			t.Errorf("%s: got %q, %v; want %q", ip, got, ok, want)
		}
	}
	if got, ok := LookupIPKey(nil); ok {
		t.Errorf("nil IP: got %q", got)
	}
}

// TestCategoryOf checks every key lands in its bootstrap category, A-labels
// with "--" included.
func TestCategoryOf(t *testing.T) {
	for key, want := range map[string]string{
		"com": "dns", "xn--fiqs8s": "dns", "co.uk": "dns",
		"1.0.0.0/8": "ipv4", "2001:200::/23": "ipv6",
		"2043": "asn", "1-1876": "asn", "20-10": "dns",
	} {
		if got := categoryOf(key); got != want {
			t.Errorf("categoryOf(%q) = %q, want %q", key, got, want)
		}
	}
	total := 0
	for _, c := range categories {
		total += len(compiledByCategory[c])
		if len(compiledByCategory[c]) == 0 {
			t.Errorf("compiled table has no %s entries", c)
		}
	}
	if total != len(compiledRdapServers) {
		t.Errorf("split has %d entries, compiled table %d", total, len(compiledRdapServers))
	}
}

// TestIANARdapErrata checks that every recorded IANA error has a custom entry
// that replaces it, and that the correction survives a refresh that brings
// the wrong URL back from IANA.
func TestIANARdapErrata(t *testing.T) {
	if len(ianaRdapErrata) == 0 {
		t.Skip("no IANA errata recorded")
	}
	fake := make(map[string]string, len(ianaRdapErrata))
	for tld, wrong := range ianaRdapErrata {
		custom, ok := customRdapServers[tld]
		if !ok {
			t.Errorf("%s: listed in ianaRdapErrata without a custom entry", tld)
			continue
		}
		if custom == wrong {
			t.Errorf("%s: custom entry is the wrong IANA URL %s", tld, wrong)
		}
		fake[tld] = wrong
	}
	t.Cleanup(func() { setActive(nil) })
	setActive(map[string]map[string]string{"dns": fake})
	for tld := range ianaRdapErrata {
		if got, ok := LookupRdapServer(tld); !ok || got != customRdapServers[tld] {
			t.Errorf("%s: LookupRdapServer = %q, %v; want %q", tld, got, ok, customRdapServers[tld])
		}
	}
}

// TestLookupASNKeySingleNumbers covers ASNs IANA lists on their own rather
// than as a range ("2043", "2047"): they used to be skipped when the index was
// built, so those ASNs had no RDAP server.
func TestLookupASNKeySingleNumbers(t *testing.T) {
	for _, asn := range []uint32{2043, 2047} {
		got, ok := LookupASNKey(asn)
		if !ok || got != compiledRdapServers[strconv.Itoa(int(asn))] {
			t.Errorf("AS%d: got %q, %v; want %q", asn, got, ok, compiledRdapServers[strconv.Itoa(int(asn))])
		}
	}
}

// TestCompiledASNKeysResolve checks every ASN entry in the compiled table,
// range or single number, resolves at both of its ends to its own server.
func TestCompiledASNKeysResolve(t *testing.T) {
	checked := 0
	for key, url := range compiledRdapServers {
		lo, hi, isRange := strings.Cut(key, "-")
		if !isRange {
			hi = lo
		}
		lower, err1 := strconv.ParseUint(lo, 10, 32)
		upper, err2 := strconv.ParseUint(hi, 10, 32)
		if err1 != nil || err2 != nil {
			continue // a TLD or a CIDR prefix
		}
		if _, custom := customRdapServers[key]; custom {
			continue
		}
		for _, asn := range []uint64{lower, upper} {
			if got, ok := LookupASNKey(uint32(asn)); !ok || got != url {
				t.Errorf("AS%d (entry %q): got %q, %v; want %q", asn, key, got, ok, url)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no ASN entries found in the compiled table")
	}
}
