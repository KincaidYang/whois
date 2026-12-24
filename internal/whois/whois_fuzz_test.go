package whois

import (
	"testing"

	"github.com/KincaidYang/whois/internal/model"
)

// FuzzParseWhoisResponse checks that no reply, however malformed, makes a
// parser panic. Every input goes to every parser, including those kept but not
// registered. The results are not checked: most inputs are rightly errors.
func FuzzParseWhoisResponse(f *testing.F) {
	parsers := []func(string, string) (model.DomainInfo, error){
		ParseWhoisResponseCN, ParseWhoisResponseHK, ParseWhoisResponseTW,
		ParseWhoisResponseSO, ParseWhoisResponseRU, ParseWhoisResponseSB,
		ParseWhoisResponseMO, ParseWhoisResponseAU, ParseWhoisResponseSG,
		ParseWhoisResponseLA, ParseWhoisResponseJP, ParseWhoisResponseEU,
		ParseWhoisResponseKR,
	}
	// One reply per format, so that mutation starts past the first checks.
	for _, s := range []string{
		"",
		// CN
		"Domain Name: example.cn\nDomain Status: ok\nSponsoring Registrar: Example\nName Server: ns1.example.cn\nRegistration Time: 2003-03-17 12:20:05\nExpiration Time: 2027-03-17 12:48:36\nDNSSEC: unsigned\n",
		// HK
		"Domain Name: example.hk\nDomain Status: Active\nDNSSEC: unsigned\nRegistrar Name: Example\nDomain Name Commencement Date: 01-01-2000\nExpiry Date: 01-01-2030\nName Servers Information:\n\nNS1.EXAMPLE.HK\nNS2.EXAMPLE.HK\n\n",
		// TW
		"Domain Name: example.tw\nDomain Status: ok\nRecord expires on 2030-01-01 00:00:00 (UTC+8)\nRecord created on 2000-01-01 00:00:00 (UTC+8)\nDomain servers in listed order:\n      ns1.example.tw\n      ns2.example.tw\n\nDNSSEC: unsigned\nRegistration Service Provider: Example\n",
		// SO, SB, LA, AU, SG (ICANN-style)
		"Domain Name: EXAMPLE.SO\r\nUpdated Date: 2024-01-01T00:00:00Z\r\nCreation Date: 2010-01-01T00:00:00Z\r\nRegistry Expiry Date: 2030-01-01T00:00:00Z\r\nRegistrar: Example\r\nRegistrar IANA ID: 292\r\nDomain Status: ok https://icann.org/epp#ok\r\nName Server: NS1.EXAMPLE.SO\r\nDNSSEC: signedDelegation\r\nDNSSEC DS Data: 2371 13 2 C988EC423E3880EB\r\n>>> Last update of WHOIS database: 2024-01-01T00:00:00Z <<<\r\n",
		// RU
		"domain:        EXAMPLE.RU\nnserver:       ns1.example.ru. 192.0.2.1\nstate:         REGISTERED, DELEGATED, VERIFIED\nregistrar:     EXAMPLE-RU\ncreated:       2000-01-01T00:00:00Z\npaid-till:     2030-01-01T00:00:00Z\n\nLast updated on 2024-01-01T00:00:00Z\n",
		// MO
		"Record created on 2000-01-01\nRecord expires on 2030-01-01\n\nDomain name servers:\n ----------------\nNS1.EXAMPLE.MO\nNS2.EXAMPLE.MO\n\n",
		// JP
		"[Domain Name] EXAMPLE.JP\n[Registrant] Example\n[Name Server] ns1.example.jp\n[Signing Key] 2371 13 2 (\n C988EC423E3880EB\n )\n[登録年月日] 2001/01/01\n[有効期限] 2030/01/31\n[状態] Active\n[最終更新] 2024/01/01 01:05:03 (JST)\n",
		// CO.JP
		"a. [ドメイン名] EXAMPLE.CO.JP\ng. [Organization] Example\np. [ネームサーバ] ns1.example.jp\n[状態] Connected (2030/01/31)\n[登録年月日] 2001/01/01\n",
		// EU
		"Domain: example.eu\nScript: LATIN\n\nRegistrar:\n        Name: Example\n        Website: https://example.eu\n\nName servers:\n        ns1.example.eu (192.0.2.1)\n        ns2.example.eu\n\nKeys:\n        flags:KSK protocol:3 algorithm:RSA_SHA256 pubKey:AwEAAQ==\n\n",
		// KR
		"# KOREAN\n\n# ENGLISH\n\nDomain Name                 : example.kr\nRegistered Date             : 2000. 01. 01.\nLast Updated Date           : 2024. 01. 01.\nExpiration Date             : 2030. 01. 01.\nAuthorized Agency           : Example(http://example.kr)\nDNSSEC                      : unsigned\n\nPrimary Name Server\n   Host Name                : ns1.example.kr\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, response string) {
		for _, parse := range parsers {
			_, _ = parse(response, "example.com")
		}
	})
}
