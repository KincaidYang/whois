package rdap

import (
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"errors"
	"io"
	"reflect"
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
// do (encoding/json v1). Those bytes are what REST and MCP clients receive
// and what the cache stores.
func parseAndEncode(t *testing.T, parse func() (any, error)) string {
	t.Helper()
	info, err := parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	b, err := jsonv1.Marshal(info)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return string(b)
}

// TestOutputUnchangedByJSONV2 pins the encoded output byte for byte, so the
// decoder used for upstream responses cannot leak into the public format.
func TestOutputUnchangedByJSONV2(t *testing.T) {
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

// TestStrictDecodingRejects covers bodies encoding/json v1 accepts and v2
// rejects. Each must fail as an unreadable response: not as a not-found,
// which would be negative-cached.
func TestStrictDecodingRejects(t *testing.T) {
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
		{"ip duplicate member", ip, `{"startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "name": "A", "name": "B"}`},
		{"asn duplicate member", asn, `{"handle": "AS64500", "handle": "AS64500"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v any
			if err := jsonv1.Unmarshal([]byte(tt.response), &v); err != nil {
				t.Fatalf("v1 is expected to accept this body: %v", err)
			}
			err := tt.parse(tt.response)
			if err == nil {
				t.Fatal("expected the strict decoder to reject the body")
			}
			if errors.Is(err, utils.ErrResourceNotFound) || errors.Is(err, ErrInvalidResponse) {
				t.Errorf("decoding failure reported as a semantic one: %v", err)
			}
		})
	}
}

// TestMemberNamesAreCaseSensitive records the other strict default. Unlike
// the cases above it raises no decoding error: a misspelled member is
// ignored, so an identifying one fails the identity check, and a descriptive
// one is missing from the result.
func TestMemberNamesAreCaseSensitive(t *testing.T) {
	if _, err := ParseRDAPResponseforDomain(`{"LDHName": "example.com"}`, "example.com"); !errors.Is(err, ErrInvalidResponse) {
		t.Errorf("misspelled ldhName: err = %v, want ErrInvalidResponse", err)
	}
	info, err := ParseRDAPResponseforDomain(`{"ldhName": "example.com", "Status": ["active"]}`, "example.com")
	if err != nil {
		t.Fatalf("misspelled status: %v", err)
	}
	if len(info.Status) != 0 {
		t.Errorf("misspelled status: got %v, want it ignored", info.Status)
	}
}

// TestDecodeErrorsStayBadResponse checks that unreadable bodies match none of
// the errors callers give a meaning to. io.ErrUnexpectedEOF matters most: v2
// wraps it for truncated input, and the upstream failure metric would count
// it as a broken connection instead of a bad response.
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

// decodeModes are the decoders compared below. "v1" and "v2-v1-options" have
// the same (lenient) semantics, so that pair isolates the cost of the entry
// point; "v2-strict" is what the parsers use, so comparing it with
// "v2-v1-options" shows the cost of the semantics.
var decodeModes = []struct {
	name   string
	decode func([]byte, any) error
}{
	{"v1", jsonv1.Unmarshal},
	{"v2-v1-options", func(b []byte, out any) error { return json.Unmarshal(b, out, jsonv1.DefaultOptionsV1()) }},
	{"v2-strict", func(b []byte, out any) error { return json.Unmarshal(b, out) }},
}

// checkSameDecoding fails unless every mode decodes data to the same value.
func checkSameDecoding[T any](tb testing.TB, data string) {
	tb.Helper()
	var want T
	for i, mode := range decodeModes {
		var got T
		if err := mode.decode([]byte(data), &got); err != nil {
			tb.Fatalf("%s: %v", mode.name, err)
		}
		if i == 0 {
			want = got
		} else if !reflect.DeepEqual(got, want) {
			tb.Fatalf("%s decoded %+v, %s decoded %+v", mode.name, got, decodeModes[0].name, want)
		}
	}
}

// TestDecodersAgreeOnValidResponses verifies that well-formed responses
// decode to the same wire structs under v1 and v2.
func TestDecodersAgreeOnValidResponses(t *testing.T) {
	t.Run("domain", func(t *testing.T) { checkSameDecoding[rdapDomainResponse](t, sampleDomain) })
	t.Run("ip", func(t *testing.T) { checkSameDecoding[rdapIPResponse](t, sampleIP) })
	t.Run("asn", func(t *testing.T) { checkSameDecoding[rdapASNResponse](t, sampleASN) })
}

func benchmarkDecode[T any](b *testing.B, data string) {
	checkSameDecoding[T](b, data)
	raw := []byte(data)
	for _, mode := range decodeModes {
		b.Run(mode.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				var out T
				if err := mode.decode(raw, &out); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkDecode compares the decoders on identical input and target types.
func BenchmarkDecode(b *testing.B) {
	b.Run("domain", func(b *testing.B) { benchmarkDecode[rdapDomainResponse](b, sampleDomain) })
	b.Run("ip", func(b *testing.B) { benchmarkDecode[rdapIPResponse](b, sampleIP) })
	b.Run("asn", func(b *testing.B) { benchmarkDecode[rdapASNResponse](b, sampleASN) })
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
