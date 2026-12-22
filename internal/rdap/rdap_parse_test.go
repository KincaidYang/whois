package rdap

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/KincaidYang/whois/internal/model"
	"github.com/KincaidYang/whois/internal/utils"
)

// TestParseRDAPDomainRegistrar covers the common gTLD shape (modeled on
// Verisign .com): top-level registrar entity with an IANA Registrar ID.
func TestParseRDAPDomainRegistrar(t *testing.T) {
	response := `{
		"objectClassName": "domain",
		"ldhName": "EXAMPLE.COM",
		"status": ["client delete prohibited"],
		"entities": [{
			"objectClassName": "entity",
			"roles": ["registrar"],
			"publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
			"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]]
		}],
		"events": [
			{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"}
		],
		"nameservers": [
			{"ldhName": "A.IANA-SERVERS.NET"},
			{"ldhName": "B.IANA-SERVERS.NET"}
		],
		"secureDNS": {
			"delegationSigned": true,
			"dsData": [{"keyTag": 370, "algorithm": 13, "digestType": 2, "digest": "BE74359954660069D5C63D200C39F5603827D7DD02B56F120EE9F3A86764247C"}]
		}
	}`

	info, err := ParseRDAPResponseforDomain(response, "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expected := model.DomainInfo{
		ObjectClassName:  model.ObjectClassDomain,
		LdhName:          "example.com",
		Registrar:        "RESERVED-Internet Assigned Numbers Authority",
		RegistrarIANAID:  "376",
		Status:           []string{"client delete prohibited"},
		RegistrationDate: "1995-08-14T04:00:00Z",
		ExpirationDate:   "2026-08-13T04:00:00Z",
		Nameservers:      []string{"a.iana-servers.net", "b.iana-servers.net"},
		SecureDNS: &model.SecureDNS{
			DelegationSigned: true,
			DSData: []model.DSData{{
				KeyTag: 370, Algorithm: 13, DigestType: 2,
				Digest: "BE74359954660069D5C63D200C39F5603827D7DD02B56F120EE9F3A86764247C",
			}},
		},
	}
	if !reflect.DeepEqual(info, expected) {
		t.Errorf("expected %+v, got %+v", expected, info)
	}
}

// TestParseRDAPDomainNonIANAPublicId verifies a public ID of another type
// (Nominet's "Registry Identifier: NOMINET") is not mistaken for the IANA
// registrar ID, and trailing-dot nameservers are normalized.
func TestParseRDAPDomainNonIANAPublicId(t *testing.T) {
	response := `{
		"ldhName": "nominet.uk",
		"entities": [{
			"roles": ["registrar"],
			"publicIds": [{"type": "Registry Identifier", "identifier": "NOMINET"}],
			"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Nominet UK"]]]
		}],
		"nameservers": [
			{"ldhName": "dns1.nominetdns.uk."},
			{"ldhName": "dns2.nominetdns.uk."}
		]
	}`

	info, err := ParseRDAPResponseforDomain(response, "nominet.uk")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Nominet UK" {
		t.Errorf("registrar: %q", info.Registrar)
	}
	if info.RegistrarIANAID != "" {
		t.Errorf("registrarIanaId should be empty for non-IANA public IDs, got %q", info.RegistrarIANAID)
	}
	if !reflect.DeepEqual(info.Nameservers, []string{"dns1.nominetdns.uk", "dns2.nominetdns.uk"}) {
		t.Errorf("nameservers not normalized: %+v", info.Nameservers)
	}
}

// TestParseRDAPDomainKeyDataOnly verifies a DENIC-style secureDNS object —
// keyData with no delegationSigned boolean — is reported as signed and the
// key material is surfaced.
func TestParseRDAPDomainKeyDataOnly(t *testing.T) {
	response := `{
		"ldhName": "denic.de",
		"status": ["active"],
		"nameservers": [{"ldhName": "ns1.denic.de."}],
		"secureDNS": {
			"keyData": [{"algorithm": 8, "flags": 257, "protocol": 3, "publicKey": "AwEAAZ4e0YL"}]
		}
	}`

	info, err := ParseRDAPResponseforDomain(response, "denic.de")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.SecureDNS.DelegationSigned {
		t.Error("keyData-only secureDNS should report delegationSigned=true")
	}
	expected := []model.KeyData{{Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAZ4e0YL"}}
	if !reflect.DeepEqual(info.SecureDNS.KeyData, expected) {
		t.Errorf("keyData: %+v", info.SecureDNS.KeyData)
	}
}

// TestParseRDAPDomainNestedRegistrar verifies the registrar entity is found
// when nested inside another entity.
func TestParseRDAPDomainNestedRegistrar(t *testing.T) {
	response := `{
		"ldhName": "example.org",
		"entities": [{
			"roles": ["registrant"],
			"entities": [{
				"roles": ["registrar"],
				"publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
				"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "MarkMonitor Inc."]]]
			}]
		}]
	}`

	info, err := ParseRDAPResponseforDomain(response, "example.org")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "MarkMonitor Inc." || info.RegistrarIANAID != "292" {
		t.Errorf("nested registrar not found: registrar=%q ianaId=%q", info.Registrar, info.RegistrarIANAID)
	}
}

// TestParseRDAPDomainNoRegistrar verifies registry-operated TLDs (.br) that
// carry no registrar entity parse cleanly with the field absent.
func TestParseRDAPDomainNoRegistrar(t *testing.T) {
	response := `{
		"ldhName": "registro.br",
		"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Owner"]]]}],
		"secureDNS": {"delegationSigned": true, "dsData": [{"keyTag": 1, "algorithm": 13, "digestType": 2, "digest": "AB"}]}
	}`

	info, err := ParseRDAPResponseforDomain(response, "registro.br")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "" || info.RegistrarIANAID != "" {
		t.Errorf("expected no registrar, got %q / %q", info.Registrar, info.RegistrarIANAID)
	}
	if !info.SecureDNS.DelegationSigned || len(info.SecureDNS.DSData) != 1 {
		t.Errorf("secureDNS: %+v", info.SecureDNS)
	}
}

// TestParseRDAPDomainDsDataWithoutBoolean verifies dsData is kept (and the
// delegation reported signed) when the registry omits delegationSigned.
func TestParseRDAPDomainDsDataWithoutBoolean(t *testing.T) {
	response := `{
		"ldhName": "example.fr",
		"secureDNS": {"dsData": [{"keyTag": 5, "algorithm": 8, "digestType": 2, "digest": "CD"}]}
	}`

	info, err := ParseRDAPResponseforDomain(response, "example.fr")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.SecureDNS.DelegationSigned || len(info.SecureDNS.DSData) != 1 {
		t.Errorf("secureDNS: %+v", info.SecureDNS)
	}
}

func TestParseRDAPDomainMalformed(t *testing.T) {
	if _, err := ParseRDAPResponseforDomain(`{"ldhName": 42`, "example.com"); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

// TestExtractRegistrarName covers the malformed-vCard branches: the function
// must return "" rather than fail on any shape a misbehaving server sends.
func TestExtractRegistrarName(t *testing.T) {
	raw := func(parts ...string) []json.RawMessage {
		out := make([]json.RawMessage, len(parts))
		for i, p := range parts {
			out[i] = json.RawMessage(p)
		}
		return out
	}
	tests := []struct {
		name  string
		vcard []json.RawMessage
		want  string
	}{
		{"nil array", nil, ""},
		{"too short", raw(`"vcard"`), ""},
		{"properties not an array", raw(`"vcard"`, `{"fn": "x"}`), ""},
		{"property not an array", raw(`"vcard"`, `[{"fn": "x"}]`), ""},
		{"property too short", raw(`"vcard"`, `[["fn", {}, "text"]]`), ""},
		{"property name not a string", raw(`"vcard"`, `[[1, {}, "text", "x"]]`), ""},
		{"no fn property", raw(`"vcard"`, `[["version", {}, "text", "4.0"]]`), ""},
		{"fn value not a string", raw(`"vcard"`, `[["fn", {}, "text", 42]]`), ""},
		{"fn after skipped properties", raw(`"vcard"`, `[["version", {}, "text", "4.0"], ["fn", {}, "text", "Registrar Inc."]]`), "Registrar Inc."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractRegistrarName(tt.vcard); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestParseRDAPIP covers the common RIR shape (modeled on ARIN): v4 CIDR,
// type, country, events and remarks.
func TestParseRDAPIP(t *testing.T) {
	response := `{
		"objectClassName": "ip network",
		"handle": "NET-192-0-2-0-1",
		"startAddress": "192.0.2.0",
		"endAddress": "192.0.2.255",
		"name": "TEST-NET-1",
		"cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
		"type": "ASSIGNMENT",
		"country": "US",
		"status": ["active"],
		"events": [
			{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
			{"eventAction": "last changed", "eventDate": "2020-06-15T12:00:00Z"}
		],
		"remarks": [{"title": "Note", "description": ["Documentation range"]}]
	}`

	info, err := ParseRDAPResponseforIP(response, "192.0.2.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expected := model.IPInfo{
		ObjectClassName:  model.ObjectClassIPNetwork,
		Handle:           "NET-192-0-2-0-1",
		StartAddress:     "192.0.2.0",
		EndAddress:       "192.0.2.255",
		CIDR:             "192.0.2.0/24",
		CIDRs:            []string{"192.0.2.0/24"},
		Name:             "TEST-NET-1",
		Type:             "ASSIGNMENT",
		Country:          "US",
		Status:           []string{"active"},
		RegistrationDate: "2010-01-01T00:00:00Z",
		LastChangedDate:  "2020-06-15T12:00:00Z",
		Remarks:          []model.Remark{{Title: "Note", Description: []string{"Documentation range"}}},
	}
	if !reflect.DeepEqual(info, expected) {
		t.Errorf("expected %+v, got %+v", expected, info)
	}
}

// TestParseRDAPIPV6Prefix verifies the v6prefix branch of CIDR extraction.
func TestParseRDAPIPV6Prefix(t *testing.T) {
	response := `{
		"handle": "2001-DB8",
		"startAddress": "2001:db8::",
		"endAddress": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"cidr0_cidrs": [{"v6prefix": "2001:db8::", "length": 32}]
	}`

	info, err := ParseRDAPResponseforIP(response, "2001:db8::/48")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.CIDR != "2001:db8::/32" {
		t.Errorf("cidr: %q", info.CIDR)
	}
}

// TestParseRDAPIPMultipleCIDRs verifies that a network announced as more than
// one CIDR block keeps every prefix instead of only the last one seen, and
// that a malformed entry with neither v4prefix nor v6prefix is skipped
// instead of producing an empty CIDR.
func TestParseRDAPIPMultipleCIDRs(t *testing.T) {
	response := `{
		"handle": "NET-192-0-2-0-1",
		"startAddress": "192.0.2.0",
		"endAddress": "192.0.2.191",
		"cidr0_cidrs": [
			{"v4prefix": "192.0.2.0", "length": 25},
			{"length": 0},
			{"v4prefix": "192.0.2.128", "length": 26}
		]
	}`

	info, err := ParseRDAPResponseforIP(response, "192.0.2.0/25")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantCIDRs := []string{"192.0.2.0/25", "192.0.2.128/26"}
	if !reflect.DeepEqual(info.CIDRs, wantCIDRs) {
		t.Errorf("CIDRs: got %v, want %v", info.CIDRs, wantCIDRs)
	}
	// The compatibility field must match the pre-CIDRs behavior (last entry
	// wins), so existing clients see the same value as before this change.
	if info.CIDR != "192.0.2.128/26" {
		t.Errorf("CIDR (last entry, kept for back-compat): got %q, want %q", info.CIDR, "192.0.2.128/26")
	}
}

func TestParseRDAPIPMalformed(t *testing.T) {
	if _, err := ParseRDAPResponseforIP(`not json`, "192.0.2.1"); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestParseRDAPASN(t *testing.T) {
	response := `{
		"objectClassName": "autnum",
		"handle": "AS64500",
		"name": "EXAMPLE-AS",
		"status": ["active"],
		"events": [
			{"eventAction": "registration", "eventDate": "2005-03-01T00:00:00Z"},
			{"eventAction": "last changed", "eventDate": "2021-11-30T08:00:00Z"}
		],
		"remarks": [{"title": "Note", "description": ["Documentation ASN"]}]
	}`

	info, err := ParseRDAPResponseforASN(response, 64500)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expected := model.ASNInfo{
		ObjectClassName:  model.ObjectClassAutnum,
		Handle:           "AS64500",
		Name:             "EXAMPLE-AS",
		Status:           []string{"active"},
		RegistrationDate: "2005-03-01T00:00:00Z",
		LastChangedDate:  "2021-11-30T08:00:00Z",
		Remarks:          []model.Remark{{Title: "Note", Description: []string{"Documentation ASN"}}},
	}
	if !reflect.DeepEqual(info, expected) {
		t.Errorf("expected %+v, got %+v", expected, info)
	}
}

func TestParseRDAPASNMalformed(t *testing.T) {
	if _, err := ParseRDAPResponseforASN(`[`, 64500); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

// TestParseRDAPRejectsWrongObject covers responses that are valid JSON but do
// not describe the requested object. Each must fail rather than become an
// empty success that would be served and cached as a real answer; an in-body
// 404 error object must read as not-found.
func TestParseRDAPRejectsWrongObject(t *testing.T) {
	type parse func(string) error
	domain := func(name string) parse {
		return func(r string) error { _, err := ParseRDAPResponseforDomain(r, name); return err }
	}
	ip := func(query string) parse {
		return func(r string) error { _, err := ParseRDAPResponseforIP(r, query); return err }
	}
	asn := func(n uint32) parse {
		return func(r string) error { _, err := ParseRDAPResponseforASN(r, n); return err }
	}
	cases := []struct {
		name     string
		parse    parse
		response string
		want     error
	}{
		{"domain null", domain("example.com"), `null`, ErrInvalidResponse},
		{"domain empty object", domain("example.com"), `{}`, ErrInvalidResponse},
		{"domain error object", domain("example.com"), `{"errorCode": 500, "title": "Internal"}`, ErrInvalidResponse},
		{"domain in-body 404", domain("example.com"), `{"errorCode": 404, "title": "Not Found"}`, utils.ErrResourceNotFound},
		{"domain wrong class", domain("example.com"), `{"objectClassName": "entity", "ldhName": "example.com"}`, ErrInvalidResponse},
		{"domain other name", domain("example.com"), `{"objectClassName": "domain", "ldhName": "example.net"}`, ErrInvalidResponse},
		{"ip empty object", ip("192.0.2.1"), `{}`, ErrInvalidResponse},
		{"ip in-body 404", ip("192.0.2.1"), `{"errorCode": 404}`, utils.ErrResourceNotFound},
		{"ip wrong class", ip("192.0.2.1"), `{"objectClassName": "autnum", "startAddress": "192.0.2.0", "endAddress": "192.0.2.255"}`, ErrInvalidResponse},
		{"ip not covering", ip("198.51.100.1"), `{"startAddress": "192.0.2.0", "endAddress": "192.0.2.255"}`, ErrInvalidResponse},
		{"ip prefix wider than network", ip("192.0.2.0/23"), `{"startAddress": "192.0.2.0", "endAddress": "192.0.2.255"}`, ErrInvalidResponse},
		{"ip family mismatch", ip("2001:db8::1"), `{"startAddress": "0.0.0.0", "endAddress": "255.255.255.255"}`, ErrInvalidResponse},
		{"ip mixed-family range", ip("192.0.2.1"), `{"startAddress": "192.0.2.0", "endAddress": "2001:db8::"}`, ErrInvalidResponse},
		{"asn null", asn(64500), `null`, ErrInvalidResponse},
		{"asn outside range", asn(64500), `{"handle": "AS64501", "startAutnum": 64501, "endAutnum": 64501}`, ErrInvalidResponse},
		{"asn wrong class", asn(64500), `{"objectClassName": "domain", "handle": "AS64500"}`, ErrInvalidResponse},
		{"asn other handle, no range", asn(64500), `{"objectClassName": "autnum", "handle": "AS64501"}`, ErrInvalidResponse},
		{"asn opaque handle, no range", asn(64500), `{"objectClassName": "autnum", "handle": "EXAMPLE-AS"}`, ErrInvalidResponse},
		{"asn no handle, no range", asn(64500), `{"objectClassName": "autnum"}`, ErrInvalidResponse},
		{"asn start only", asn(64500), `{"handle": "AS64500", "startAutnum": 70000}`, ErrInvalidResponse},
		{"asn end only", asn(64500), `{"handle": "AS64500", "endAutnum": 64500}`, ErrInvalidResponse},
		{"asn inverted range", asn(64500), `{"startAutnum": 64511, "endAutnum": 64496}`, ErrInvalidResponse},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.parse(c.response); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// TestParseRDAPAcceptsEquivalentSpellings covers the variations real servers
// send for the right object: uppercase and trailing-dot names (Verisign
// answers EXAMPLE.COM), a U-label name for an IDN query, an IPv4-mapped
// start address, a single address inside the network, and an autnum given
// only by an "AS<number>" handle.
func TestParseRDAPAcceptsEquivalentSpellings(t *testing.T) {
	if _, err := ParseRDAPResponseforDomain(`{"objectClassName": "domain", "ldhName": "EXAMPLE.COM."}`, "example.com"); err != nil {
		t.Errorf("uppercase/trailing-dot ldhName: %v", err)
	}
	if _, err := ParseRDAPResponseforDomain(`{"unicodeName": "müller.com"}`, "xn--mller-kva.com"); err != nil {
		t.Errorf("unicodeName for an IDN query: %v", err)
	}
	if _, err := ParseRDAPResponseforIP(`{"startAddress": "::ffff:192.0.2.0", "endAddress": "192.0.2.255"}`, "192.0.2.77"); err != nil {
		t.Errorf("IPv4-mapped start address: %v", err)
	}
	if _, err := ParseRDAPResponseforIP(`{"startAddress": "2001:db8::", "endAddress": "2001:db8::ffff"}`, "2001:db8::/112"); err != nil {
		t.Errorf("prefix exactly the network: %v", err)
	}
	if _, err := ParseRDAPResponseforASN(`{"objectClassName": "autnum", "handle": "as64500"}`, 64500); err != nil {
		t.Errorf("autnum without a range, named by its handle: %v", err)
	}
	if _, err := ParseRDAPResponseforASN(`{"startAutnum": 64496, "endAutnum": 64511}`, 64500); err != nil {
		t.Errorf("ASN inside a block: %v", err)
	}
}

// TestParseRDAPIPStringCIDRLength covers registro.br, which sends the cidr0
// length as a string, and lengths that are not a valid integer prefix length
// for the family: those entries are dropped, never coerced into a fabricated
// prefix (20.5 must not become /20).
func TestParseRDAPIPStringCIDRLength(t *testing.T) {
	parse := func(cidrs string) []string {
		t.Helper()
		info, err := ParseRDAPResponseforIP(`{"objectClassName": "ip network", "startAddress": "200.160.0.0",
			"endAddress": "200.160.15.255", "cidr0_cidrs": [`+cidrs+`]}`, "200.160.2.3")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return info.CIDRs
	}
	if got := parse(`{"length": "20", "v4prefix": "200.160.0.0"}`); !reflect.DeepEqual(got, []string{"200.160.0.0/20"}) {
		t.Errorf("string length: CIDRs = %v, want [200.160.0.0/20]", got)
	}
	if got := parse(`{"length": 20, "v4prefix": "200.160.0.0"}`); !reflect.DeepEqual(got, []string{"200.160.0.0/20"}) {
		t.Errorf("numeric length: CIDRs = %v, want [200.160.0.0/20]", got)
	}
	for _, bad := range []string{`"20.5"`, `20.5`, `"NaN"`, `"twenty"`, `null`, `-1`, `33`} {
		if got := parse(`{"length": ` + bad + `, "v4prefix": "200.160.0.0"}`); len(got) != 0 {
			t.Errorf("length %s: CIDRs = %v, want the entry dropped", bad, got)
		}
	}
	if got := parse(`{"length": 48, "v6prefix": "2001:db8::"}`); !reflect.DeepEqual(got, []string{"2001:db8::/48"}) {
		t.Errorf("v6 length 48: CIDRs = %v, want it kept (valid for IPv6)", got)
	}
}

// TestParseRDAPIPInvalidCIDRPrefix verifies cidr0 entries whose prefix is not
// an address of its field's family are dropped while the valid ones stay:
// "bogus" with length 24 used to come out as "bogus/24".
func TestParseRDAPIPInvalidCIDRPrefix(t *testing.T) {
	info, err := ParseRDAPResponseforIP(`{"objectClassName": "ip network", "startAddress": "200.160.0.0",
		"endAddress": "200.160.15.255", "cidr0_cidrs": [
			{"v4prefix": "bogus", "length": 24},
			{"v4prefix": "2001:db8::", "length": 24},
			{"v6prefix": "200.160.0.0", "length": 24},
			{"v6prefix": "fe80::%eth0", "length": 64},
			{"v4prefix": "200.160.0.0", "length": 20},
			{"v6prefix": "2001:0db8:0000::", "length": 32}
		]}`, "200.160.2.3")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"200.160.0.0/20", "2001:db8::/32"}
	if !reflect.DeepEqual(info.CIDRs, want) {
		t.Errorf("CIDRs = %q, want %q", info.CIDRs, want)
	}
	if info.CIDR != "2001:db8::/32" {
		t.Errorf("CIDR = %q, want the last valid entry", info.CIDR)
	}
}

// TestExtractRegistrarNameOrg covers SWITCH's vCard for .ch and .li, which
// names the registrar in "org" and has no "fn"; "fn" wins when both exist.
func TestExtractRegistrarNameOrg(t *testing.T) {
	for body, want := range map[string]string{
		`["vcard", [["version", {}, "text", "4.0"], ["org", {}, "text", "MarkMonitor"], ["kind", {}, "text", "group"]]]`: "MarkMonitor",
		`["vcard", [["org", {}, "text", "Org"], ["fn", {}, "text", "Name"]]]`:                                            "Name",
		`["vcard", [["fn", {}, "text", ""], ["org", {}, "text", "Org"]]]`:                                                "Org",
	} {
		var vcard []json.RawMessage
		if err := json.Unmarshal([]byte(body), &vcard); err != nil {
			t.Fatal(err)
		}
		if got := extractRegistrarName(vcard); got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
}
