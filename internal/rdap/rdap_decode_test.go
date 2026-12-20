package rdap

import (
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/KincaidYang/whois/internal/utils"
)

// The samples below are synthetic but shaped like registry responses,
// including members the parsers ignore: the decoder still has to validate
// those.

const sampleDomain = `{
	"rdapConformance": ["rdap_level_0", "icann_rdap_response_profile_1"],
	"objectClassName": "domain",
	"handle": "1234_DOMAIN-EXAMPLE",
	"ldhName": "XN--MLLER-KVA.EXAMPLE",
	"unicodeName": "müller.example",
	"links": [{"rel": "self", "href": "https://rdap.example/domain/xn--mller-kva.example", "type": "application/rdap+json"}],
	"status": ["client transfer prohibited", "active"],
	"entities": [{
		"objectClassName": "entity",
		"handle": "9999",
		"roles": ["registrar"],
		"publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
		"vcardArray": ["vcard", [
			["version", {}, "text", "4.0"],
			["fn", {}, "text", "Example & Söhne <Registrar>"],
			["adr", {}, "text", ["", "", "1 Example Street", "Example City", "", "00000", ""]]
		]],
		"entities": [{
			"objectClassName": "entity",
			"roles": ["abuse"],
			"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["tel", {"type": "voice"}, "uri", "tel:+1.5555550100"]]]
		}]
	}],
	"events": [
		{"eventAction": "registration", "eventDate": "2001-02-03T04:05:06Z"},
		{"eventAction": "expiration", "eventDate": "2031-02-03T04:05:06Z"},
		{"eventAction": "last changed", "eventDate": "2025-06-07T10:09:10+02:00"},
		{"eventAction": "last update of RDAP database", "eventDate": "2026-01-02T03:04:05Z"}
	],
	"nameservers": [
		{"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.NET."},
		{"objectClassName": "nameserver", "ldhName": "ns2.example.net"}
	],
	"secureDNS": {
		"delegationSigned": true,
		"dsData": [{"keyTag": 370, "algorithm": 13, "digestType": 2, "digest": "BE74359954"}]
	},
	"notices": [{"title": "Terms of Use", "description": ["Service subject to Terms of Use."]}]
}`

const sampleIP = `{
	"rdapConformance": ["rdap_level_0", "cidr0"],
	"objectClassName": "ip network",
	"handle": "NET-192-0-2-0-1",
	"startAddress": "192.0.2.0",
	"endAddress": "192.0.2.255",
	"ipVersion": "v4",
	"name": "TEST-NET-1",
	"type": "ASSIGNMENT",
	"country": "US",
	"parentHandle": null,
	"cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 25}, {"v4prefix": "192.0.2.128", "length": "25"}],
	"status": ["active"],
	"events": [
		{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
		{"eventAction": "last changed", "eventDate": "2020-06-15T12:00:00Z"}
	],
	"remarks": [{"title": "Note", "description": ["Documentation range", "RFC 5737"]}],
	"port43": "whois.example"
}`

const sampleASN = `{
	"rdapConformance": ["rdap_level_0"],
	"objectClassName": "autnum",
	"handle": "AS64496",
	"startAutnum": 64496,
	"endAutnum": 64511,
	"name": "EXAMPLE-AS",
	"status": ["active"],
	"events": [
		{"eventAction": "registration", "eventDate": "2005-03-01T00:00:00Z"},
		{"eventAction": "last changed", "eventDate": "2021-11-30T08:00:00Z"}
	],
	"remarks": [{"title": "Note", "description": ["Documentation ASN"]}],
	"port43": "whois.example"
}`

// parseAndEncode runs a parser and encodes its result the way the handlers
// do. Those bytes are what REST and MCP clients receive
// and what the cache stores.
func parseAndEncode(t *testing.T, parse func() (any, error)) string {
	t.Helper()
	info, err := parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return string(b)
}

// TestOutputSnapshot pins the encoded output byte for byte, so a change in how
// upstream responses are decoded cannot leak into the public format.
func TestOutputSnapshot(t *testing.T) {
	tests := []struct {
		name  string
		parse func() (any, error)
		want  string
	}{
		{
			"domain",
			func() (any, error) { return ParseRDAPResponseforDomain(sampleDomain, "xn--mller-kva.example") },
			`{"objectClassName":"domain","ldhName":"xn--mller-kva.example","unicodeName":"müller.example",` +
				`"registrar":"Example \u0026 Söhne \u003cRegistrar\u003e","registrarIanaId":"9999",` +
				`"status":["client transfer prohibited","active"],` +
				`"registrationDate":"2001-02-03T04:05:06Z","expirationDate":"2031-02-03T04:05:06Z","lastChangedDate":"2025-06-07T08:09:10Z",` +
				`"nameservers":["ns1.example.net","ns2.example.net"],` +
				`"secureDNS":{"delegationSigned":true,"dsData":[{"keyTag":370,"algorithm":13,"digestType":2,"digest":"BE74359954"}]},` +
				`"lastUpdateOfRdapDb":"2026-01-02T03:04:05Z"}`,
		},
		{
			"ip",
			func() (any, error) { return ParseRDAPResponseforIP(sampleIP, "192.0.2.1") },
			`{"objectClassName":"ip network","handle":"NET-192-0-2-0-1","startAddress":"192.0.2.0","endAddress":"192.0.2.255",` +
				`"cidr":"192.0.2.128/25","cidrs":["192.0.2.0/25","192.0.2.128/25"],"name":"TEST-NET-1","type":"ASSIGNMENT","country":"US",` +
				`"status":["active"],"registrationDate":"2010-01-01T00:00:00Z","lastChangedDate":"2020-06-15T12:00:00Z",` +
				`"remarks":[{"title":"Note","description":["Documentation range","RFC 5737"]}]}`,
		},
		{
			"asn",
			func() (any, error) { return ParseRDAPResponseforASN(sampleASN, 64500) },
			`{"objectClassName":"autnum","handle":"AS64496","name":"EXAMPLE-AS","status":["active"],` +
				`"registrationDate":"2005-03-01T00:00:00Z","lastChangedDate":"2021-11-30T08:00:00Z",` +
				`"remarks":[{"title":"Note","description":["Documentation ASN"]}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseAndEncode(t, tt.parse); got != tt.want {
				t.Errorf("output changed\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}

// TestLenientDecoding records that responses are decoded with the lenient
// rules of the encoding/json API, on purpose: a duplicate member, invalid
// UTF-8 or a member name in another case, anywhere in a registry's response,
// must not turn the whole lookup into a failure. The strict defaults of
// encoding/json/v2 would reject the first two outright.
func TestLenientDecoding(t *testing.T) {
	domain := func(r string) error { _, err := ParseRDAPResponseforDomain(r, "example.com"); return err }
	ip := func(r string) error { _, err := ParseRDAPResponseforIP(r, "192.0.2.1"); return err }
	asn := func(r string) error { _, err := ParseRDAPResponseforASN(r, 64500); return err }

	tests := []struct {
		name     string
		parse    func(string) error
		response string
	}{
		{"domain duplicate member", domain, `{"ldhName": "example.com", "ldhName": "example.com"}`},
		{"domain duplicate inside ignored member", domain, `{"ldhName": "example.com", "notices": [{"title": "a", "title": "b"}]}`},
		{"domain duplicate inside vCard", domain, `{"ldhName": "example.com", "entities": [{"roles": ["registrar"],
			"vcardArray": ["vcard", [["fn", {"x": 1, "x": 2}, "text", "Registrar"]]]}]}`},
		{"domain invalid UTF-8", domain, "{\"ldhName\": \"example.com\", \"status\": [\"\xff\"]}"},
		{"domain lone surrogate", domain, `{"ldhName": "example.com", "status": ["\ud800"]}`},
		{"domain member name case", domain, `{"LDHName": "example.com"}`},
		{"ip duplicate member", ip, `{"startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "name": "A", "name": "B"}`},
		{"asn duplicate member", asn, `{"handle": "AS64500", "handle": "AS64500"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.parse(tt.response); err != nil {
				t.Errorf("expected the response to be accepted, got %v", err)
			}
		})
	}
}

// TestDecodeErrorsStayBadResponse checks that unreadable bodies match none of
// the errors callers give a meaning to. io.ErrUnexpectedEOF matters most:
// encoding/json/v2 wraps it for truncated input, and the upstream failure
// metric would count it as a broken connection instead of a bad response.
func TestDecodeErrorsStayBadResponse(t *testing.T) {
	parsers := map[string]func(string) error{
		"domain": func(r string) error { _, err := ParseRDAPResponseforDomain(r, "example.com"); return err },
		"ip":     func(r string) error { _, err := ParseRDAPResponseforIP(r, "192.0.2.1"); return err },
		"asn":    func(r string) error { _, err := ParseRDAPResponseforASN(r, 64500); return err },
	}
	bodies := map[string]string{
		"empty":         ``,
		"open object":   `{`,
		"cut in string": `{"handle": "AS645`,
		"not JSON":      `<html>`,
		"trailing data": `{} {}`,
		"wrong type":    `{"status": "active"}`,
		"not an object": `[]`,
	}
	for kind, parse := range parsers {
		for name, body := range bodies {
			t.Run(kind+"/"+name, func(t *testing.T) {
				err := parse(body)
				if err == nil {
					t.Fatal("expected an error")
				}
				for _, sentinel := range []error{io.ErrUnexpectedEOF, utils.ErrResourceNotFound, ErrInvalidResponse} {
					if errors.Is(err, sentinel) {
						t.Errorf("err = %v, must not match %v", err, sentinel)
					}
				}
			})
		}
	}
}

func TestParseRDAPResponseforDomainIDNAndVCardOrder(t *testing.T) {
	const response = `{
		"objectClassName":"domain",
		"ldhName":"xn--bcher-kva.de",
		"unicodeName":"bücher.de",
		"entities":[
			{"roles":["technical"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Technical Contact"]]]},
			{"roles":["registrar"],"vcardArray":["vcard",[
				["version",{},"text","4.0"],
				["org",{"type":"work"},"text","Wrong Org Name"],
				["adr",{},"text",["","","Example Street","Berlin","","10115","Germany"]],
				["fn",{"language":"de"},"text","Bücher Registrar GmbH"]
			]]}
		]
	}`
	info, err := ParseRDAPResponseforDomain(response, "xn--bcher-kva.de")
	if err != nil {
		t.Fatal(err)
	}
	if info.Registrar != "Bücher Registrar GmbH" || info.LdhName != "xn--bcher-kva.de" || info.ObjectClassName != "domain" {
		t.Fatalf("unexpected parsed domain: %+v", info)
	}
}
