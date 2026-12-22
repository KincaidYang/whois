package whois

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/model"
	"github.com/KincaidYang/whois/internal/utils"
)

func TestParseWhoisResponseCN(t *testing.T) {
	response := `Registration Time: 2025-03-01 12:00:00
Expiration Time: 2026-03-01 12:00:00
Name Server: ns1.example.com
Name Server: ns2.example.com
DNSSEC: unsigned
Sponsoring Registrar: Example Registrar
Domain Status: active`

	domain := "example.cn"
	expected := model.DomainInfo{
		ObjectClassName:  model.ObjectClassDomain,
		LdhName:          domain,
		RegistrationDate: "2025-03-01T04:00:00Z", // Converted from CST to UTC
		ExpirationDate:   "2026-03-01T04:00:00Z",
		Nameservers:      []string{"ns1.example.com", "ns2.example.com"},
		SecureDNS:        &model.SecureDNS{DelegationSigned: false},
		Registrar:        "Example Registrar",
		Status:           []string{"active"},
	}

	domainInfo, err := ParseWhoisResponseCN(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !reflect.DeepEqual(domainInfo, expected) {
		t.Errorf("expected %+v, got %+v", expected, domainInfo)
	}
}

func TestParseWhoisResponseLA(t *testing.T) {
	// 测试用的原始 Whois 响应数据
	response := `Domain Name: NIC.LA
Registry Domain ID: D472370-LANIC
Registrar WHOIS Server: whois.nic.la
Registrar URL:
Updated Date: 2016-10-17T04:13:14.0Z
Creation Date: 2000-11-20T01:00:00.0Z
Registry Expiry Date: 2026-11-20T23:59:59.0Z
Registrar: TLD Registrar Solutions Ltd
Registrar IANA ID:
Domain Status: serverTransferProhibited https://icann.org/epp#serverTransferProhibited
Domain Status: serverUpdateProhibited https://icann.org/epp#serverUpdateProhibited
Domain Status: serverDeleteProhibited https://icann.org/epp#serverDeleteProhibited
Domain Status: serverRenewProhibited https://icann.org/epp#serverRenewProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registrant Email: https://whois.nic.la/contact/nic.la/registrant
Admin Email: https://whois.nic.la/contact/nic.la/admin
Tech Email: https://whois.nic.la/contact/nic.la/tech
Name Server: NS0.CENTRALNIC-DNS.COM
Name Server: NS1.CENTRALNIC-DNS.COM
Name Server: NS2.CENTRALNIC-DNS.COM
Name Server: NS3.CENTRALNIC-DNS.COM
Name Server: NS4.CENTRALNIC-DNS.COM
Name Server: NS5.CENTRALNIC-DNS.COM
DNSSEC: unsigned
Registrar Abuse Contact Email: abuse@centralnic.com
Registrar Abuse Contact Phone: +44.2033880600
URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/
>>> Last update of WHOIS database: 2025-10-12T05:44:20.0Z <<<`

	domain := "nic.la"
	domainInfo, err := ParseWhoisResponseLA(response, domain)

	if err != nil {
		t.Fatalf("ParseWhoisResponseLA returned an error: %v", err)
	}

	// 验证域名
	if domainInfo.LdhName != domain {
		t.Errorf("Expected ldhName %s, got %s", domain, domainInfo.LdhName)
	}

	// 验证注册商
	expectedRegistrar := "TLD Registrar Solutions Ltd"
	if domainInfo.Registrar != expectedRegistrar {
		t.Errorf("Expected registrar %s, got %s", expectedRegistrar, domainInfo.Registrar)
	}

	// 验证创建日期（归一化为 RFC 3339 UTC，小数秒被丢弃）
	expectedCreationDate := "2000-11-20T01:00:00Z"
	if domainInfo.RegistrationDate != expectedCreationDate {
		t.Errorf("Expected registration date %s, got %s", expectedCreationDate, domainInfo.RegistrationDate)
	}

	// 验证过期日期
	expectedExpiryDate := "2026-11-20T23:59:59Z"
	if domainInfo.ExpirationDate != expectedExpiryDate {
		t.Errorf("Expected expiration date %s, got %s", expectedExpiryDate, domainInfo.ExpirationDate)
	}

	// 验证更新日期
	expectedUpdatedDate := "2016-10-17T04:13:14Z"
	if domainInfo.LastChangedDate != expectedUpdatedDate {
		t.Errorf("Expected lastChanged date %s, got %s", expectedUpdatedDate, domainInfo.LastChangedDate)
	}

	// 验证名称服务器（统一小写）
	expectedNameServers := []string{
		"ns0.centralnic-dns.com",
		"ns1.centralnic-dns.com",
		"ns2.centralnic-dns.com",
		"ns3.centralnic-dns.com",
		"ns4.centralnic-dns.com",
		"ns5.centralnic-dns.com",
	}
	if !reflect.DeepEqual(domainInfo.Nameservers, expectedNameServers) {
		t.Errorf("Nameservers: got %v, want %v", domainInfo.Nameservers, expectedNameServers)
	}

	// 验证 DNSSEC
	if domainInfo.SecureDNS == nil || domainInfo.SecureDNS.DelegationSigned {
		t.Errorf("SecureDNS: got %+v, want unsigned", domainInfo.SecureDNS)
	}

	// 验证域名状态（EPP 引用 URL 被剥离）
	expectedStatuses := []string{
		"serverTransferProhibited",
		"serverUpdateProhibited",
		"serverDeleteProhibited",
		"serverRenewProhibited",
		"clientTransferProhibited",
	}
	if !reflect.DeepEqual(domainInfo.Status, expectedStatuses) {
		t.Errorf("Status: got %v, want %v", domainInfo.Status, expectedStatuses)
	}

	// 验证数据库最后更新时间（归一化为 RFC 3339 UTC）
	expectedDBUpdate := "2025-10-12T05:44:20Z"
	if domainInfo.LastUpdateOfRdapDb != expectedDBUpdate {
		t.Errorf("Expected last update of DB %s, got %s", expectedDBUpdate, domainInfo.LastUpdateOfRdapDb)
	}

	// 验证 Registrar IANA ID 为空（因为原始数据中是空的）
	if domainInfo.RegistrarIANAID != "" {
		t.Errorf("Expected empty Registrar IANA ID, got %s", domainInfo.RegistrarIANAID)
	}
}

// TestParseWhoisResponseLA_RegistrarIANAID guards against the regex regression
// where a trailing `$` anchor (or a newline-crossing `\s*`) stopped the field
// from being captured when it is present and followed by more lines.
func TestParseWhoisResponseLA_RegistrarIANAID(t *testing.T) {
	response := `Domain Name: EXAMPLE.LA
Creation Date: 2000-11-20T01:00:00.0Z
Registry Expiry Date: 2026-11-20T23:59:59.0Z
Registrar: TLD Registrar Solutions Ltd
Registrar IANA ID: 1234
Domain Status: serverTransferProhibited https://icann.org/epp#serverTransferProhibited
Name Server: ns1.example.la
DNSSEC: unsigned
>>> Last update of WHOIS database: 2024-01-01T00:00:00.0Z <<<`

	domainInfo, err := ParseWhoisResponseLA(response, "example.la")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if domainInfo.RegistrarIANAID != "1234" {
		t.Errorf("Expected Registrar IANA ID 1234, got %q", domainInfo.RegistrarIANAID)
	}
}

func TestParseWhoisResponseLA_DomainNotFound(t *testing.T) {
	// Live whois.nic.la answer for an unregistered name.
	response := "The queried object does not exist: DOMAIN NOT FOUND\r\n" +
		">>> Last update of WHOIS database: 2026-09-26T15:35:35.0Z <<<\r\n"

	domain := "notfound.la"
	_, err := ParseWhoisResponseLA(response, domain)

	if err == nil {
		t.Error("Expected error for domain not found, but got nil")
		return
	}

	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("Expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseHK(t *testing.T) {
	response := "Domain Name: example.hk\n" +
		"Domain Name Commencement Date: 01-03-2010\n" +
		"Expiry Date: 01-03-2026\n" +
		"Registrar Name: Example HK Registrar\n" +
		"Domain Status: Active\n" +
		"DNSSEC: unsigned\n" +
		"Name Servers Information:\n" +
		"\n" +
		"ns1.example.com\n" +
		"ns2.example.com\n"

	domain := "example.hk"
	info, err := ParseWhoisResponseHK(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.LdhName != domain {
		t.Errorf("LdhName: got %q, want %q", info.LdhName, domain)
	}
	if info.Registrar != "Example HK Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01" {
		t.Errorf("RegistrationDate: got %q, want 2010-03-01", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01" {
		t.Errorf("ExpirationDate: got %q, want 2026-03-01", info.ExpirationDate)
	}
	if info.SecureDNS == nil || info.SecureDNS.DelegationSigned {
		t.Errorf("SecureDNS: got %+v, want unsigned", info.SecureDNS)
	}
}

func TestParseWhoisResponseHK_NotFound(t *testing.T) {
	response := "The domain has not been registered.\n" // live whois.hkirc.hk
	_, err := ParseWhoisResponseHK(response, "notfound.hk")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseTW(t *testing.T) {
	response := `Registration Service Provider: Example TW Registrar
Domain Status: active
Record created on 2010-03-01 08:00:00
Record expires on 2026-03-01 08:00:00
DNSSEC: unsigned
Domain servers in listed order:
   ns1.example.com
   ns2.example.com

`
	domain := "example.tw"
	info, err := ParseWhoisResponseTW(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example TW Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	// Dates converted from CST (UTC+8) to UTC: 08:00:00 CST = 00:00:00 UTC
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q, want 2010-03-01T00:00:00Z", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q, want 2026-03-01T00:00:00Z", info.ExpirationDate)
	}
	if len(info.Status) == 0 || info.Status[0] != "active" {
		t.Errorf("Status: got %v", info.Status)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
}

func TestParseWhoisResponseTW_NotFound(t *testing.T) {
	response := "No Found\n" // live whois.twnic.net.tw
	_, err := ParseWhoisResponseTW(response, "notfound.tw")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseSO(t *testing.T) {
	response := `Registrar: Example SO Registrar
Domain Status: active
Registrar IANA ID: 1234
Creation Date: 2010-03-01T00:00:00Z
Registry Expiry Date: 2026-03-01T00:00:00Z
Updated Date: 2025-01-01T00:00:00Z
Name Server: ns1.example.so
Name Server: ns2.example.so
DNSSEC: unsigned
Last update of WHOIS database: 2025-10-12T05:44:20Z <<<`

	domain := "example.so"
	info, err := ParseWhoisResponseSO(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example SO Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	if info.RegistrarIANAID != "1234" {
		t.Errorf("RegistrarIANAID: got %q", info.RegistrarIANAID)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
}

func TestParseWhoisResponseSO_NotFound(t *testing.T) {
	// Live whois.nic.so answer for an unregistered name.
	response := "Domain Name: notfound.so\r\nThe queried object does not exist: No Object Found\r\n" +
		">>> Last update of WHOIS database: 2026-09-26T15:30:40.869Z <<<\r\n"
	_, err := ParseWhoisResponseSO(response, "notfound.so")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseRU(t *testing.T) {
	response := `% WHOIS server

domain: EXAMPLE.RU
nserver: ns1.example.ru
nserver: ns2.example.ru
state: REGISTERED, DELEGATED
registrar: Example RU Registrar
created: 2010-03-01T00:00:00Z
paid-till: 2026-03-01T00:00:00Z
Last updated on 2025-10-12T05:44:20Z`

	domain := "example.ru"
	info, err := ParseWhoisResponseRU(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example RU Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
	if len(info.Status) == 0 {
		t.Error("Status is empty")
	}
}

func TestParseWhoisResponseRU_NotFound(t *testing.T) {
	response := `% No entries found for the selected source(s).`
	_, err := ParseWhoisResponseRU(response, "notfound.ru")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseSB(t *testing.T) {
	response := `Registrar: Example SB Registrar
Domain Status: active
Registrar IANA ID: 5678
Creation Date: 2010-03-01T00:00:00Z
Registry Expiry Date: 2026-03-01T00:00:00Z
Updated Date: 2025-01-01T00:00:00Z
Name Server: ns1.example.sb
DNSSEC: unsigned
Last update of WHOIS database: 2025-10-12T05:44:20Z <<<`

	domain := "example.sb"
	info, err := ParseWhoisResponseSB(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example SB Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
}

func TestParseWhoisResponseSB_NotFound(t *testing.T) {
	// Live whois.nic.net.sb answer for an unregistered name.
	response := "Domain Name: notfound.com.sb\r\nThe queried object does not exist: No Object Found\r\n"
	_, err := ParseWhoisResponseSB(response, "notfound.sb")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseMO(t *testing.T) {
	response := `
Record created on 2010-03-01
Record expires on 2026-03-01

Domain name servers:
 ---
 ns1.example.mo
 ns2.example.mo

`
	domain := "example.mo"
	info, err := ParseWhoisResponseMO(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.LdhName != domain {
		t.Errorf("LdhName: got %q", info.LdhName)
	}
	if info.RegistrationDate != "2010-03-01" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
}

func TestParseWhoisResponseMO_NotFound(t *testing.T) {
	response := "% Domain Information over Whois protocol\n%\n\nNo match for notfound.mo\n" // live whois.monic.mo
	_, err := ParseWhoisResponseMO(response, "notfound.mo")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseAU(t *testing.T) {
	response := "Registrar Name: Example AU Registrar\r\n" +
		"Registrar IANA ID: 9012\r\n" +
		"Status: serverHold\r\n" +
		"Creation Date: 2010-03-01T00:00:00Z\r\n" +
		"Registry Expiry Date: 2026-03-01T00:00:00Z\r\n" +
		"Last Modified: 2025-01-01T00:00:00Z\r\n" +
		"Name Server: ns1.example.au\r\n" +
		"Name Server: ns2.example.au\r\n" +
		"DNSSEC: unsigned\r\n" +
		"Last update of WHOIS database: 2025-10-12T00:00:00Z\r\n"

	domain := "example.com.au"
	info, err := ParseWhoisResponseAU(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example AU Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
	if len(info.Status) == 0 || info.Status[0] != "serverHold" {
		t.Errorf("Status: got %v", info.Status)
	}
}

func TestParseWhoisResponseAU_NotFound(t *testing.T) {
	response := "Domain not found.\r\n" // live whois.auda.org.au
	_, err := ParseWhoisResponseAU(response, "notfound.com.au")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseSG(t *testing.T) {
	response := "Registrar: Example SG Registrar\r\n" +
		"Domain Status: Active\r\n" +
		"Creation Date: 2010-03-01T00:00:00Z\r\n" +
		"Expiration Date: 2026-03-01T00:00:00Z\r\n" +
		"Modified Date: 2025-01-01T00:00:00Z\r\n" +
		"Name Servers: ns1.example.sg\r\n" +
		"Name Servers: ns2.example.sg\r\n" +
		"DNSSEC: unsigned\r\n"

	domain := "example.sg"
	info, err := ParseWhoisResponseSG(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Example SG Registrar" {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if info.RegistrationDate != "2010-03-01T00:00:00Z" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01T00:00:00Z" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
}

func TestParseWhoisResponseSG_NotFound(t *testing.T) {
	response := "Not found: notfound.sg\r\n" // live whois.sgnic.sg
	_, err := ParseWhoisResponseSG(response, "notfound.sg")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseJP(t *testing.T) {
	response := `[Domain Name] EXAMPLE.JP
[Registrant] Example JP Corp
[Name Server] ns1.example.jp
[Name Server] ns2.example.jp
[登録年月日] 2010/03/01
[有効期限] 2026/03/01
[状態] Active
[最終更新] 2025/01/01 09:00:00 (JST)`

	domain := "example.jp"
	info, err := ParseWhoisResponseJP(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.LdhName != "example.jp" {
		t.Errorf("LdhName: got %q, want example.jp (lowercased from response)", info.LdhName)
	}
	if info.Registrar != "" {
		t.Errorf("Registrar: got %q, want empty (JPRS whois discloses no separate registrar)", info.Registrar)
	}
	if info.Registrant != "Example JP Corp" {
		t.Errorf("Registrant: got %q", info.Registrant)
	}
	if info.RegistrationDate != "2010-03-01" {
		t.Errorf("RegistrationDate: got %q", info.RegistrationDate)
	}
	if info.ExpirationDate != "2026-03-01" {
		t.Errorf("ExpirationDate: got %q", info.ExpirationDate)
	}
	// 2025/01/01 09:00:00 JST = 2025-01-01T00:00:00Z
	if info.LastChangedDate != "2025-01-01T00:00:00Z" {
		t.Errorf("LastChangedDate: got %q, want 2025-01-01T00:00:00Z", info.LastChangedDate)
	}
	if len(info.Nameservers) != 2 {
		t.Errorf("Nameservers count: got %d, want 2", len(info.Nameservers))
	}
	if info.SecureDNS == nil || info.SecureDNS.DelegationSigned {
		t.Errorf("SecureDNS: got %+v, want unsigned", info.SecureDNS)
	}
}

func TestParseWhoisResponseJP_CoJp(t *testing.T) {
	response := `a. [ドメイン名] EXAMPLE.CO.JP
g. [Organization] Example CO JP Corp
p. [ネームサーバ] ns1.example.co.jp
[登録年月日] 2010/03/01
[状態] Connected (2026/03/01)
[最終更新] 2025/01/01 09:00:00 (JST)`

	domain := "example.co.jp"
	info, err := ParseWhoisResponseJP(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "" {
		t.Errorf("Registrar: got %q, want empty (JPRS whois discloses no separate registrar)", info.Registrar)
	}
	if info.Registrant != "Example CO JP Corp" {
		t.Errorf("Registrant: got %q", info.Registrant)
	}
	if info.ExpirationDate != "2026-03-01" {
		t.Errorf("ExpirationDate from status: got %q", info.ExpirationDate)
	}
}

func TestParseWhoisResponseJP_NotFound(t *testing.T) {
	response := `No match!!`
	_, err := ParseWhoisResponseJP(response, "notfound.jp")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseEU(t *testing.T) {
	// 真实 whois.eu 响应节选（前缀的 % 法律声明省略）
	response := `% WHOIS eurid.eu
Domain: eurid.eu
Script: LATIN

Registrant:
        NOT DISCLOSED!
        Visit www.eurid.eu for the web-based WHOIS.

Technical:
        Organisation: EURid vzw
        Language: en
        Email: tech@eurid.eu

Registrar:
        Name: EURid vzw
        Website: https://www.eurid.eu

Name servers:
        ns3.eurid.eu (2001:67c:9c:3937::253)
        ns3.eurid.eu (185.36.4.253)
        nsp.netnod.se
        ns1.eurid.eu (2001:67c:9c:3937::252)
        ns1.eurid.eu (185.36.4.252)

Keys:
        flags:KSK protocol:3 algorithm:RSA_SHA256 pubKey:AwEAAcOQldGtC33GLx8s335UscKMPlWjDXCqbhR2QyAYcfS4CZS6YHg3A1Zz

Please visit www.eurid.eu for more info.
`

	domain := "eurid.eu"
	expected := model.DomainInfo{
		ObjectClassName: model.ObjectClassDomain,
		LdhName:         domain,
		Registrar:       "EURid vzw",
		Nameservers:     []string{"ns3.eurid.eu", "nsp.netnod.se", "ns1.eurid.eu"},
		SecureDNS:       &model.SecureDNS{DelegationSigned: true},
	}

	domainInfo, err := ParseWhoisResponseEU(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(domainInfo, expected) {
		t.Errorf("expected %+v, got %+v", expected, domainInfo)
	}
}

func TestParseWhoisResponseEU_Unsigned(t *testing.T) {
	response := `% WHOIS example.eu
Domain: example.eu
Script: LATIN

Registrar:
        Name: Example Registrar BV
        Website: https://registrar.example

Name servers:
        ns1.example.net
        ns2.example.net

Please visit www.eurid.eu for more info.
`

	domainInfo, err := ParseWhoisResponseEU(response, "example.eu")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if domainInfo.SecureDNS == nil || domainInfo.SecureDNS.DelegationSigned {
		t.Errorf("expected unsigned secureDNS, got %+v", domainInfo.SecureDNS)
	}
	if len(domainInfo.Nameservers) != 2 {
		t.Errorf("nameservers: %+v", domainInfo.Nameservers)
	}
}

func TestParseWhoisResponseEU_NotFound(t *testing.T) {
	response := `% WHOIS zzz-notexist.eu
Domain: zzz-notexist.eu
Script: LATIN
Status: AVAILABLE
`

	_, err := ParseWhoisResponseEU(response, "zzz-notexist.eu")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseKR(t *testing.T) {
	// 真实 whois.kr 响应节选（韩文段在前、英文段在后）
	response := `query : naver.kr


# KOREAN(UTF8)

도메인이름                  : naver.kr
등록일                      : 2007. 02. 28.
최근 정보 변경일            : 2018. 02. 28.
사용 종료일                 : 2027. 02. 28.
등록대행자                  : (주)가비아(http://www.gabia.co.kr)
DNSSEC                      : 미서명

1차 네임서버 정보
   호스트이름               : ns1.naver.com

2차 네임서버 정보
   호스트이름               : ns2.naver.com


# ENGLISH

Domain Name                 : naver.kr
Registrant                  : NAVER Corp.
Registrant Address          : 6 Buljung-ro, Bundang-gu, Seongnam-si, Gyeonggi-do, 463-867, Korea, &nbsp;
Registrant Zip Code         : 463867
Administrative Contact(AC)  : NAVER Corp.
AC E-Mail                   : dl_ssl@navercorp.com
AC Phone Number             : +82.28293528
Registered Date             : 2007. 02. 28.
Last Updated Date           : 2018. 02. 28.
Expiration Date             : 2027. 02. 28.
Publishes                   : Y
Authorized Agency           : Gabia, Inc.(http://www.gabia.co.kr)
DNSSEC                      : unsigned

Primary Name Server
   Host Name                : ns1.naver.com

Secondary Name Server
   Host Name                : ns2.naver.com


- KISA/KRNIC WHOIS Service -
`

	domain := "naver.kr"
	expected := model.DomainInfo{
		ObjectClassName:  model.ObjectClassDomain,
		LdhName:          domain,
		RegistrationDate: "2007-02-28",
		LastChangedDate:  "2018-02-28",
		ExpirationDate:   "2027-02-28",
		Registrar:        "Gabia, Inc.",
		Nameservers:      []string{"ns1.naver.com", "ns2.naver.com"},
		SecureDNS:        &model.SecureDNS{DelegationSigned: false},
	}

	domainInfo, err := ParseWhoisResponseKR(response, domain)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(domainInfo, expected) {
		t.Errorf("expected %+v, got %+v", expected, domainInfo)
	}
}

func TestParseWhoisResponseKR_NotFound(t *testing.T) {
	response := `query : zzz-notexist.kr


# KOREAN(UTF8)

상기 도메인이름은 등록되어 있지 않습니다.


# ENGLISH

The requested domain was not found in the Registry or Registrar’s WHOIS Server.


- KISA/KRNIC WHOIS Service -
`

	_, err := ParseWhoisResponseKR(response, "zzz-notexist.kr")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseWhoisResponseKR_Restricted(t *testing.T) {
	// 注册资格受限的域名（如 nic.kr）不返回任何字段
	response := `query : nic.kr


# KOREAN(UTF8)

상기 도메인이름은 도메인이름의 안정적 관리와 공공의 이익 등을 위하여 
등록자격이 제한된 도메인이름입니다.


# ENGLISH

This request domain name is restricted to specifically qualified registrants for stable management of domain names and public interest.


- KISA/KRNIC WHOIS Service -
`

	_, err := ParseWhoisResponseKR(response, "nic.kr")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

func TestParseDSRecord(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   model.DSData
		wantOK bool
	}{
		{
			name:   "single-line DS record",
			in:     "12345 8 2 49FD46E6C4B45C55D4AC",
			want:   model.DSData{KeyTag: 12345, Algorithm: 8, DigestType: 2, Digest: "49FD46E6C4B45C55D4AC"},
			wantOK: true,
		},
		{
			name:   "digest split across fields is concatenated",
			in:     "7240 8 2 E147A85589E24FE0 DBB5980C73501B5D",
			want:   model.DSData{KeyTag: 7240, Algorithm: 8, DigestType: 2, Digest: "E147A85589E24FE0DBB5980C73501B5D"},
			wantOK: true,
		},
		{
			name:   "too few fields",
			in:     "12345 8 2",
			wantOK: false,
		},
		{
			name:   "non-numeric keyTag",
			in:     "abc 8 2 DEADBEEF",
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseDSRecord(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("ok: got %v, want %v", ok, tc.wantOK)
			}
			if ok && got != tc.want {
				t.Errorf("DSData: got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseWhoisResponseSO_DSData(t *testing.T) {
	// A signed .so domain carries a single-line DS record in "DNSSEC DS Data".
	response := `Registrar: Example SO Registrar
Domain Status: active
Registrar IANA ID: 1234
Creation Date: 2010-03-01T00:00:00Z
Registry Expiry Date: 2026-03-01T00:00:00Z
Name Server: ns1.example.so
DNSSEC: signedDelegation
DNSSEC DS Data: 12345 8 2 49FD46E6C4B45C55D4AC1BFB1B2C3D4E5F60718293A4B5C6`

	info, err := ParseWhoisResponseSO(response, "example.so")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.SecureDNS == nil || !info.SecureDNS.DelegationSigned {
		t.Fatalf("SecureDNS: got %+v, want signed", info.SecureDNS)
	}
	want := []model.DSData{{KeyTag: 12345, Algorithm: 8, DigestType: 2, Digest: "49FD46E6C4B45C55D4AC1BFB1B2C3D4E5F60718293A4B5C6"}}
	if !reflect.DeepEqual(info.SecureDNS.DSData, want) {
		t.Errorf("DSData: got %+v, want %+v", info.SecureDNS.DSData, want)
	}
}

func TestParseWhoisResponseJP_SignedAltLabel(t *testing.T) {
	// JPRS labels the DS record "s. [署名鍵]" in the prefixed (co.jp) layout
	// instead of "[Signing Key]". Both spellings reach the same parser, and
	// only the unprefixed one was covered. This layout also runs the record
	// straight into the next field with no blank line between them, so the
	// "\n[" end boundary decides where the key stops rather than "\n\n".
	response := `a. [ドメイン名]                 EXAMPLE.CO.JP
g. [Organization]               Example CO JP Corp
p. [ネームサーバ]               ns1.example.co.jp
s. [署名鍵]                     12345 13 2 (
                                A1B2C3D4E5F60718293A4B5C6D7E8F90
                                1122334455667788990AABBCCDDEEFF0 )
[登録年月日]                    2010/03/01
[状態]                          Connected (2026/03/01)
[最終更新]                      2025/01/01 09:00:00 (JST)`

	info, err := ParseWhoisResponseJP(response, "example.co.jp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.SecureDNS == nil || !info.SecureDNS.DelegationSigned {
		t.Fatalf("SecureDNS: got %+v, want signed", info.SecureDNS)
	}
	want := []model.DSData{{
		KeyTag:     12345,
		Algorithm:  13,
		DigestType: 2,
		Digest:     "A1B2C3D4E5F60718293A4B5C6D7E8F901122334455667788990AABBCCDDEEFF0",
	}}
	if !reflect.DeepEqual(info.SecureDNS.DSData, want) {
		t.Errorf("DSData: got %+v, want %+v", info.SecureDNS.DSData, want)
	}
}

func TestParseWhoisResponseJP_Signed(t *testing.T) {
	// Excerpt of the real default (Japanese-label) JPRS response for a
	// DNSSEC-signed domain. [Signing Key] carries a DS record
	// ("keyTag algorithm digestType digest") with the digest wrapped in
	// parentheses across continuation lines.
	response := `Domain Information: [ドメイン情報]
[Domain Name]                   JPRS.JP

[登録者名]                      株式会社日本レジストリサービス
[Registrant]                    Japan Registry Services Co.,Ltd.

[Name Server]                   ns1.jprs.jp
[Name Server]                   ns2.jprs.jp
[Signing Key]                   7240 8 2 (
                                E147A85589E24FE0DBB5980C73501B5D
                                D656BE5550714F150BE574AE8777B77D )

[登録年月日]                    2001/02/02
[有効期限]                      2027/02/28
[状態]                          Active
[最終更新]                      2026/03/01 01:05:03 (JST)`

	info, err := ParseWhoisResponseJP(response, "jprs.jp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.SecureDNS == nil || !info.SecureDNS.DelegationSigned {
		t.Fatalf("SecureDNS: got %+v, want signed", info.SecureDNS)
	}
	want := []model.DSData{{
		KeyTag:     7240,
		Algorithm:  8,
		DigestType: 2,
		Digest:     "E147A85589E24FE0DBB5980C73501B5DD656BE5550714F150BE574AE8777B77D",
	}}
	if !reflect.DeepEqual(info.SecureDNS.DSData, want) {
		t.Errorf("DSData: got %+v, want %+v", info.SecureDNS.DSData, want)
	}
}

// whois.nic.so and whois.nic.net.sb answer with CRLF line endings (the
// fixtures above are LF-only). Without normalization the registrar and IANA
// ID kept a trailing \r and the database timestamp kept its " <<<" marker.
func TestParseWhoisResponseSOSB_CRLF(t *testing.T) {
	crlf := func(lines ...string) string { return strings.Join(lines, "\r\n") + "\r\n" }
	cases := []struct {
		name  string
		parse func(string, string) (model.DomainInfo, error)
		body  string
	}{
		{"so", ParseWhoisResponseSO, crlf(
			"Domain Name: example.so",
			"Updated Date: 2025-12-23T10:34:08Z",
			"Creation Date: 2011-01-24T00:00:00Z",
			"Registry Expiry Date: 2027-01-24T00:00:00Z",
			"Registrar: Example Registrar",
			"Registrar IANA ID: 292",
			"Domain Status: active https://icann.org/epp#active",
			"Name Server: ns1.example.com",
			"DNSSEC: unsigned",
			">>> Last update of WHOIS database: 2026-09-26T13:54:43.412Z <<<",
		)},
		{"sb", ParseWhoisResponseSB, crlf(
			"Domain Name: example.com.sb",
			"Updated Date: 2026-03-25T10:39:29Z",
			"Creation Date: 2007-11-14T21:18:38Z",
			"Registry Expiry Date: 2027-04-26T07:00:00Z",
			"Registrar: Example Registrar",
			"Registrar IANA ID: 292",
			"Domain Status: active https://icann.org/epp#active",
			"Name Server: ns1.example.com",
			"DNSSEC: unsigned",
			">>> Last update of WHOIS database: 2026-09-26T13:54:36.643Z <<<",
		)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info, err := c.parse(c.body, "example."+c.name)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if info.Registrar != "Example Registrar" {
				t.Errorf("Registrar: got %q", info.Registrar)
			}
			if info.RegistrarIANAID != "292" {
				t.Errorf("RegistrarIANAID: got %q", info.RegistrarIANAID)
			}
			if _, err := time.Parse(time.RFC3339, info.LastUpdateOfRdapDb); err != nil {
				t.Errorf("LastUpdateOfRdapDb not normalized: got %q", info.LastUpdateOfRdapDb)
			}
			if len(info.Status) != 1 || info.Status[0] != "active" {
				t.Errorf("Status: got %q", info.Status)
			}
		})
	}
}

// .ru/.su print nameservers as FQDNs with the trailing root dot; the RDAP path
// strips it, so the WHOIS path must too for the output to be uniform.
func TestParseWhoisResponseRU_NameserverTrailingDot(t *testing.T) {
	response := "domain:        EXAMPLE.RU\n" +
		"nserver:       ns1.example.com.\n" +
		"nserver:       NS2.example.com.\n" +
		"state:         REGISTERED, DELEGATED, VERIFIED\n" +
		"registrar:     RU-CENTER-RU\n" +
		"created:       2004-03-03T21:00:00Z\n" +
		"paid-till:     2027-03-04T21:00:00Z\n"
	info, err := ParseWhoisResponseRU(response, "example.ru")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"ns1.example.com", "ns2.example.com"}
	if len(info.Nameservers) != len(want) || info.Nameservers[0] != want[0] || info.Nameservers[1] != want[1] {
		t.Errorf("Nameservers: got %q, want %q", info.Nameservers, want)
	}
}

// TestParseWhoisUnreadableIsNotNotFound verifies an answer that is neither a
// record nor the registry's not-found message — a rate-limit or maintenance
// notice, an empty or truncated reply — is reported as unrecognized, not as
// not-found. The latter is a 404 that gets negative-cached, which for a
// registered name would be a wrong, sticky answer.
func TestParseWhoisUnreadableIsNotNotFound(t *testing.T) {
	parsers := map[string]func(string, string) (model.DomainInfo, error){
		"cn": ParseWhoisResponseCN, "hk": ParseWhoisResponseHK, "tw": ParseWhoisResponseTW,
		"so": ParseWhoisResponseSO, "ru": ParseWhoisResponseRU, "sb": ParseWhoisResponseSB,
		"mo": ParseWhoisResponseMO, "au": ParseWhoisResponseAU, "sg": ParseWhoisResponseSG,
		"la": ParseWhoisResponseLA, "jp": ParseWhoisResponseJP, "eu": ParseWhoisResponseEU,
		"kr": ParseWhoisResponseKR,
	}
	responses := []string{
		"",
		"%ERROR:201: access denied\r\n",
		"Query rate limit exceeded. Please try again later.\n",
		"The WHOIS service is under maintenance.\n",
		"Domain Name: example\n", // truncated
	}
	for tld, parse := range parsers {
		for _, r := range responses {
			_, err := parse(r, "example."+tld)
			if errors.Is(err, utils.ErrDomainNotFound) {
				t.Errorf("%s: %q read as not-found", tld, r)
			} else if !errors.Is(err, ErrUnrecognizedResponse) {
				t.Errorf("%s: %q: err = %v, want ErrUnrecognizedResponse", tld, r, err)
			}
		}
	}
}

// TestParseWhoisResponseCN_NotFound pins CNNIC's not-found message, which had
// no test before (live whois.cnnic.cn answer).
func TestParseWhoisResponseCN_NotFound(t *testing.T) {
	_, err := ParseWhoisResponseCN("No matching record.\r\n", "notfound.cn")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("expected ErrDomainNotFound, got %v", err)
	}
}

// TestParseWhoisResponseRU_NameserverGlue covers in-bailiwick nameservers,
// which .ru prints with their glue addresses on the same line
// ("ns5.nic.ru. 31.177.67.100, 2a02:..."): only the host name belongs in
// the nameserver list.
func TestParseWhoisResponseRU_NameserverGlue(t *testing.T) {
	response := "domain:        NIC.RU\n" +
		"nserver:       ns5.nic.ru. 31.177.67.100, 2a02:2090:e800:9000:31:177:67:100\n" +
		"nserver:       ns9.nic.ru. 31.177.85.186\n" +
		"nserver:       ns.example.net.\n" +
		"state:         REGISTERED, DELEGATED, VERIFIED\n" +
		"registrar:     RU-CENTER-RU\n" +
		"created:       1997-11-28T00:00:00Z\n" +
		"paid-till:     2027-12-01T00:00:00Z\n"
	info, err := ParseWhoisResponseRU(response, "nic.ru")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"ns5.nic.ru", "ns9.nic.ru", "ns.example.net"}
	if !slices.Equal(info.Nameservers, want) {
		t.Errorf("Nameservers: got %q, want %q", info.Nameservers, want)
	}
}

// TestParseWhoisResponseJP_EmptyNameServer covers a "[Name Server]" line with
// no value: the pattern used to run on into the next line and list its
// first token ("[Signing") as a nameserver.
func TestParseWhoisResponseJP_EmptyNameServer(t *testing.T) {
	response := `[Domain Name] EXAMPLE.JP
[Registrant] Example JP Corp
[Name Server]
[Signing Key]
[登録年月日] 2010/03/01
[有効期限] 2026/03/01
[状態] Active`
	info, err := ParseWhoisResponseJP(response, "example.jp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(info.Nameservers) != 0 {
		t.Errorf("Nameservers: got %q, want none", info.Nameservers)
	}
}

// TestParseWhoisResponseJP_EmptyDates covers records whose dates JPRS leaves
// empty (excerpts of live answers). The date patterns used to run on into the
// next line, so nic.ad.jp got the connection date's label and value as its
// registrationDate, and example.co.jp failed as unrecognized.
func TestParseWhoisResponseJP_EmptyDates(t *testing.T) {
	info, err := ParseWhoisResponseJP(`Domain Information: [ドメイン情報]
a. [ドメイン名]                 NIC.AD.JP
g. [Organization]               Japan Network Information Center
p. [ネームサーバ]               ns3.nic.ad.jp
[状態]                          Connected (2027/03/31)
[ロック状態]                    AgentChangeLocked
[登録年月日]                     
[接続年月日]                    2015/04/07
[最終更新]                      2026/08/18 16:38:00 (JST)
`, "nic.ad.jp")
	if err != nil {
		t.Fatalf("nic.ad.jp: %v", err)
	}
	if info.RegistrationDate != "" || info.ExpirationDate != "2027-03-31" {
		t.Errorf("nic.ad.jp: registration %q, expiration %q; want empty and 2027-03-31", info.RegistrationDate, info.ExpirationDate)
	}

	info, err = ParseWhoisResponseJP(`Domain Information: [ドメイン情報]
a. [ドメイン名]                 EXAMPLE.CO.JP
g. [Organization]               Reserved Domain Name
p. [ネームサーバ]               
s. [署名鍵]                     
[状態]                          Reserved
[登録年月日]                     
[接続年月日]                     
[最終更新]                      2000/08/31 19:32:02 (JST)
`, "example.co.jp")
	if err != nil {
		t.Fatalf("example.co.jp: %v", err)
	}
	if info.RegistrationDate != "" || info.ExpirationDate != "" || !slices.Equal(info.Status, []string{"Reserved"}) {
		t.Errorf("example.co.jp: got %+v, want no dates and status Reserved", info)
	}

	// Cut off before the end of the record: not enough to go by.
	_, err = ParseWhoisResponseJP("a. [ドメイン名]                 NIC.AD.JP\n[状態]      Connected (2027/03/31)\n", "nic.ad.jp")
	if !errors.Is(err, ErrUnrecognizedResponse) {
		t.Errorf("truncated: err = %v, want ErrUnrecognizedResponse", err)
	}
}

// TestParseWhoisCRLF verifies values captured to the end of a line carry no
// "\r" when a registry answers with CRLF line endings.
func TestParseWhoisCRLF(t *testing.T) {
	response := "Domain Name: example.cn\r\n" +
		"ROID: 20030312s10001s00012345-cn\r\n" +
		"Domain Status: ok\r\n" +
		"Registrant: Example Ltd\r\n" +
		"Sponsoring Registrar: Alibaba Cloud Computing Co., Ltd.\r\n" +
		"Name Server: ns1.example.cn\r\n" +
		"Registration Time: 2003-03-17 12:20:05\r\n" +
		"Expiration Time: 2030-03-17 12:48:36\r\n" +
		"DNSSEC: unsigned\r\n"
	info, err := ParseWhoisResponseCN(response, "example.cn")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Registrar != "Alibaba Cloud Computing Co., Ltd." {
		t.Errorf("Registrar: got %q", info.Registrar)
	}
	if strings.Contains(fmt.Sprintf("%+v", info), "\r") {
		t.Errorf("a parsed value still holds a carriage return: %+v", info)
	}
}

// TestParseWhoisReservedNames verifies the notices CNNIC and HKIRC send for
// names they keep back from registration read as not-found, not as an
// unrecognized reply: that was an uncached 500 (live answers for gov.cn and
// www.hk).
func TestParseWhoisReservedNames(t *testing.T) {
	_, err := ParseWhoisResponseCN("the Domain Name you apply can not be registered online. Please consult your Domain Name registrar\n", "gov.cn")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("cn: err = %v, want ErrDomainNotFound", err)
	}
	_, err = ParseWhoisResponseHK("This domain is currently not available for registration. Please select other domain. \r\n", "www.hk")
	if !errors.Is(err, utils.ErrDomainNotFound) {
		t.Errorf("hk: err = %v, want ErrDomainNotFound", err)
	}
}

// TestParseWhoisNoInventedUpdateTime verifies lastUpdateOfRdapDb stays empty
// for registries whose WHOIS replies state no database update time. It used to
// carry the time of the query, which reads as if the registry had said so.
func TestParseWhoisNoInventedUpdateTime(t *testing.T) {
	for name, tc := range map[string]struct {
		parse    func(string, string) (model.DomainInfo, error)
		response string
	}{
		"example.cn": {ParseWhoisResponseCN, "Domain Name: example.cn\nSponsoring Registrar: Example\nRegistration Time: 2003-03-17 12:20:05\nExpiration Time: 2027-03-17 12:48:36\n"},
		"example.jp": {ParseWhoisResponseJP, "[Domain Name]  EXAMPLE.JP\n[登録年月日]  2001/02/02\n[有効期限]  2027/02/28\n[最終更新]  2026/03/01 01:05:03 (JST)\n"},
		"example.eu": {ParseWhoisResponseEU, "Domain: example.eu\n\nRegistrar:\n        Name: Example\n"},
	} {
		info, err := tc.parse(tc.response, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if info.LastUpdateOfRdapDb != "" {
			t.Errorf("%s: lastUpdateOfRdapDb = %q, want empty", name, info.LastUpdateOfRdapDb)
		}
	}
}

// TestParseWhoisResponseCNThrottled verifies CNNIC's throttling notice is
// reported as upstream rate limiting, and only when it is the whole first
// line of an answer without a record.
func TestParseWhoisResponseCNThrottled(t *testing.T) {
	for _, r := range []string{"Queried interval is too short.\r\n", "\nQueried interval is too short.", "queried interval is too short.\n\n"} {
		if _, err := ParseWhoisResponseCN(r, "example.cn"); !errors.Is(err, utils.ErrUpstreamRateLimited) {
			t.Errorf("%q: err = %v, want ErrUpstreamRateLimited", r, err)
		}
	}
	for _, r := range []string{
		"Domain Name: example.cn\nRegistrant: Queried interval is too short.\n",
		"Notice: Queried interval is too short.\n",
	} {
		if _, err := ParseWhoisResponseCN(r, "example.cn"); !errors.Is(err, ErrUnrecognizedResponse) {
			t.Errorf("%q: err = %v, want ErrUnrecognizedResponse", r, err)
		}
	}
	record := "Domain Name: example.cn\nRegistrant: Queried interval is too short.\nSponsoring Registrar: Example\nRegistration Time: 2003-03-17 12:20:05\nExpiration Time: 2027-03-17 12:48:36\n"
	if info, err := ParseWhoisResponseCN(record, "example.cn"); err != nil || info.Registrar != "Example" {
		t.Errorf("record: got %+v, %v", info, err)
	}
}
