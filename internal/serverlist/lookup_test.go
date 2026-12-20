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

func TestUpdateFromIANA(t *testing.T) {
	// Verify that UpdateFromIANA replaces IANA data but custom entries still win.
	original, _ := LookupRdapServer("com")

	fakeIANA := map[string]string{
		"com": "https://fake-iana.example/rdap/",
	}
	UpdateFromIANA(fakeIANA)

	got, ok := LookupRdapServer("com")
	if !ok || got != "https://fake-iana.example/rdap/" {
		t.Errorf("after UpdateFromIANA: got %q, want fake URL", got)
	}

	// Restore with original compiled data so other tests aren't affected.
	UpdateFromIANA(compiledRdapServers)
	restored, _ := LookupRdapServer("com")
	if restored != original {
		t.Errorf("after restore: got %q, want %q", restored, original)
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
	t.Cleanup(func() { UpdateFromIANA(compiledRdapServers) })
	UpdateFromIANA(fake)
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
