package whois

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KincaidYang/whois/internal/model"
	"github.com/KincaidYang/whois/internal/utils"
)

// Registry-local zones for WHOIS responses whose timestamps carry no offset.
var (
	zoneCST = time.FixedZone("CST", 8*3600) // .cn .tw .mo (China Standard Time)
	zoneSGT = time.FixedZone("SGT", 8*3600) // .sg
	zoneJST = time.FixedZone("JST", 9*3600) // .jp
)

// 预编译正则表达式（所有解析器共享，避免每次调用重复编译）
var (
	// CN / xn--fiqs8s / xn--fiqz9s
	reCNCreationDate = regexp.MustCompile(`Registration Time: (.*)`)
	reCNExpiryDate   = regexp.MustCompile(`Expiration Time: (.*)`)
	reCNNameServer   = regexp.MustCompile(`Name Server: (.*)`)
	reCNDNSSEC       = regexp.MustCompile(`DNSSEC: (.*)`)
	reCNRegistrar    = regexp.MustCompile(`Sponsoring Registrar: (.*)`)
	reCNDomainStatus = regexp.MustCompile(`Domain Status: (.*)`)

	// HK / xn--j6w193g
	reHKCreationDate = regexp.MustCompile(`Domain Name Commencement Date: (.*)`)
	reHKExpiryDate   = regexp.MustCompile(`Expiry Date: (.*)`)
	reHKNameServer   = regexp.MustCompile(`Name Servers Information:\s*\n\n((?:.+\n)+)`)
	reHKDNSSEC       = regexp.MustCompile(`DNSSEC: (.*)`)
	reHKRegistrar    = regexp.MustCompile(`Registrar Name: (.*)`)
	reHKDomainStatus = regexp.MustCompile(`Domain Status: (.*)`)

	// TW
	reTWRegistrar    = regexp.MustCompile(`Registration Service Provider: (.*)`)
	reTWDomainStatus = regexp.MustCompile(`Domain Status: (.*)`)
	reTWCreationDate = regexp.MustCompile(`Record created on ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})`)
	reTWExpiryDate   = regexp.MustCompile(`Record expires on ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})`)
	reTWNameServer   = regexp.MustCompile(`(?s)Domain servers in listed order:\n\s+(.*?)\n\n`)
	reTWDNSSEC       = regexp.MustCompile(`DNSSEC: (.*)`)

	// SO
	reSORegistrar          = regexp.MustCompile(`Registrar: (.*)`)
	reSODomainStatus       = regexp.MustCompile(`Domain Status: (.*)`)
	reSOUpdatedDate        = regexp.MustCompile(`Updated Date: (.*)`)
	reSORegistrarIANAID    = regexp.MustCompile(`Registrar IANA ID: (.*)`)
	reSOCreationDate       = regexp.MustCompile(`Creation Date: (.*)`)
	reSOExpiryDate         = regexp.MustCompile(`Registry Expiry Date: (.*)`)
	reSONameServer         = regexp.MustCompile(`Name Server: (.*)`)
	reSODNSSEC             = regexp.MustCompile(`DNSSEC: (.*)`)
	reSODNSSecDSData       = regexp.MustCompile(`DNSSEC DS Data: (.*)`)
	reSOLastUpdateOfRDAPDB = regexp.MustCompile(`Last update of WHOIS database: (.*)`)

	// RU / SU
	reRURegistrar          = regexp.MustCompile(`registrar: (.*)`)
	reRUCreationDate       = regexp.MustCompile(`created:\s+(.*)`)
	reRUExpiryDate         = regexp.MustCompile(`paid-till:\s+(.*)`)
	reRUNameServer         = regexp.MustCompile(`nserver:[ \t]+(\S+)`) // the host only, not its glue addresses
	reRUDomainStatus       = regexp.MustCompile(`state:\s+(.*)`)
	reRULastUpdateOfRDAPDB = regexp.MustCompile(`Last updated on (.*)`)

	// SB
	reSBCreationDate       = regexp.MustCompile(`Creation Date: (.*)`)
	reSBExpiryDate         = regexp.MustCompile(`Registry Expiry Date: (.*)`)
	reSBNameServer         = regexp.MustCompile(`Name Server: (.*)`)
	reSBDNSSEC             = regexp.MustCompile(`DNSSEC: (.*)`)
	reSBRegistrar          = regexp.MustCompile(`Registrar: (.*)`)
	reSBDomainStatus       = regexp.MustCompile(`Domain Status: (.*)`)
	reSBUpdatedDate        = regexp.MustCompile(`Updated Date: (.*)`)
	reSBRegistrarIANAID    = regexp.MustCompile(`Registrar IANA ID: (.*)`)
	reSBDNSSecDSData       = regexp.MustCompile(`DNSSEC DS Data: (.*)`)
	reSBLastUpdateOfRDAPDB = regexp.MustCompile(`Last update of WHOIS database: (.*)`)

	// MO
	reMOCreationDate = regexp.MustCompile(`Record created on (.*)`)
	reMOExpiryDate   = regexp.MustCompile(`Record expires on (.*)`)
	reMONameServer   = regexp.MustCompile(`Domain name servers:\s*\n\s*-+\n((?:.+\n)+)`)

	// AU
	reAURegistrar          = regexp.MustCompile(`Registrar Name: (.*)`)
	reAURegistrarIANAID    = regexp.MustCompile(`Registrar IANA ID: (.*)`)
	reAUDomainStatus       = regexp.MustCompile(`Status: (.*)`)
	reAUCreationDate       = regexp.MustCompile(`Creation Date: (.*)`)
	reAUExpiryDate         = regexp.MustCompile(`Registry Expiry Date: (.*)`)
	reAUUpdatedDate        = regexp.MustCompile(`Last Modified: (.*)`)
	reAUNameServer         = regexp.MustCompile(`Name Server: (.*)`)
	reAUDNSSEC             = regexp.MustCompile(`DNSSEC: (.*)`)
	reAUDNSSecDSData       = regexp.MustCompile(`DNSSEC DS Data: (.*)`)
	reAULastUpdateOfRDAPDB = regexp.MustCompile(`Last update of WHOIS database: ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)`)

	// SG
	reSGCreationDate = regexp.MustCompile(`Creation Date:\s+(.*)`)
	reSGExpiryDate   = regexp.MustCompile(`Expiration Date:\s+(.*)`)
	reSGNameServer   = regexp.MustCompile(`Name Servers?:\s+(.*)`)
	reSGDNSSEC       = regexp.MustCompile(`DNSSEC:\s+(.*)`)
	reSGRegistrar    = regexp.MustCompile(`Registrar:\s+(.*)`)
	reSGDomainStatus = regexp.MustCompile(`Domain Status:\s+(.*)`)
	reSGUpdatedDate  = regexp.MustCompile(`Modified Date:\s+(.*)`)

	// LA
	reLARegistrar          = regexp.MustCompile(`Registrar:\s+(.+)`)
	reLARegistrarIANAID    = regexp.MustCompile(`Registrar IANA ID:[ \t]*(.*)`)
	reLADomainStatus       = regexp.MustCompile(`Domain Status:\s+(.+)`)
	reLACreationDate       = regexp.MustCompile(`Creation Date:\s+(.+)`)
	reLAExpiryDate         = regexp.MustCompile(`Registry Expiry Date:\s+(.+)`)
	reLAUpdatedDate        = regexp.MustCompile(`Updated Date:\s+(.+)`)
	reLANameServer         = regexp.MustCompile(`Name Server:\s+(.+)`)
	reLADNSSEC             = regexp.MustCompile(`DNSSEC:\s+(.+)`)
	reLALastUpdateOfRDAPDB = regexp.MustCompile(`>>> Last update of WHOIS database:\s+(.+)`)

	// EU (EURid)。port-43 响应不含任何日期与联系人信息（隐私政策），
	// 可提取的字段只有注册商、域名服务器与 DNSSEC 公钥。
	reEURegistrarName = regexp.MustCompile(`Registrar:\s*\n\s*Name:\s*(.*)`)
	reEUNameServers   = regexp.MustCompile(`(?s)Name servers:\s*\n(.*?)\n\s*\n`)
	reEUStatus        = regexp.MustCompile(`Status:\s*(.*)`)
	reEUKeys          = regexp.MustCompile(`\nKeys:\s*\n`)

	// KR (KISA/KRNIC)。响应分韩文/英文两段，只解析 "# ENGLISH" 之后的部分。
	reKRCreationDate = regexp.MustCompile(`Registered Date\s*:\s*(.*)`)
	reKRUpdatedDate  = regexp.MustCompile(`Last Updated Date\s*:\s*(.*)`)
	reKRExpiryDate   = regexp.MustCompile(`Expiration Date\s*:\s*(.*)`)
	reKRRegistrar    = regexp.MustCompile(`Authorized Agency\s*:\s*(.*)`)
	reKRNameServer   = regexp.MustCompile(`Host Name\s*:\s*(.*)`)
	reKRDNSSEC       = regexp.MustCompile(`DNSSEC\s*:\s*(.*)`)

	// JP WHOIS 预编译正则表达式。标签与值之间只允许空格/制表符：\s 会越过
	// 换行，把空字段读成下一行的内容。
	// 格式1：.jp 域名
	reJPDomainName = regexp.MustCompile(`\[Domain Name\][ \t]+(.*)`)
	reJPRegistrant = regexp.MustCompile(`\[Registrant\][ \t]+(.*)`)
	reJPNameServer = regexp.MustCompile(`\[Name Server\][ \t]+(\S+)`)
	// 格式2：.co.jp 等变体域名
	reJPDomainNameAlt = regexp.MustCompile(`a\.\s*\[ドメイン名\][ \t]+(.*)`)
	reJPOrganization  = regexp.MustCompile(`g\.\s*\[Organization\][ \t]+(.*)`)
	reJPNameServerAlt = regexp.MustCompile(`p\.[ \t]*\[ネームサーバ\][ \t]+(\S+)`)
	// 通用字段
	reJPCreationDate = regexp.MustCompile(`\[登録年月日\][ \t]+(.*)`)
	reJPExpiryDate   = regexp.MustCompile(`\[有効期限\][ \t]+(.*)`)
	reJPStatus       = regexp.MustCompile(`\[状態\][ \t]+(.*)`)
	reJPLockStatus   = regexp.MustCompile(`\[ロック状態\][ \t]+(.*)`)
	reJPUpdatedDate  = regexp.MustCompile(`\[最終更新\][ \t]+(.*)`)
	// 工具正则
	reJPExpiryInStatus = regexp.MustCompile(`\((\d{4}/\d{2}/\d{2})\)`)
	reTZSuffix         = regexp.MustCompile(`\s*\([A-Z]+\)\s*$`)
	reMultiSpace       = regexp.MustCompile(`\s+`)
)

// ErrUnrecognizedResponse marks a WHOIS answer that is neither a record the
// parser could read (required fields missing) nor the registry's explicit
// not-found message: a rate-limit or maintenance notice, a changed format, a
// truncated reply. It is not cached, so the next request asks again — unlike
// ErrDomainNotFound, which is a 404 and negative-cached.
var ErrUnrecognizedResponse = errors.New("unrecognized WHOIS response")

// Explicit not-found messages, as the registries send them (each verified
// against a live query for a nonexistent name). Matched case-insensitively.
const (
	markerCN    = "No matching record"                 // CNNIC (.cn, .中国, .中國)
	markerHK    = "The domain has not been registered" // HKIRC
	markerTW    = "No Found"                           // TWNIC
	markerICANN = "The queried object does not exist"  // .so, .sb, .la (ICANN-style)
	markerRU    = "No entries found"                   // TCI (.ru, .su)
	markerMO    = "No match for"                       // MONIC
	markerAU    = "Domain not found"                   // auDA
	markerSG    = "Not found:"                         // SGNIC
	markerJP    = "No match!!"                         // JPRS
	// Names the registry keeps back from registration (gov.cn, www.hk) get a
	// notice instead of a record. Like an unregistered name, there is
	// nothing to show.
	markerCNReserved = "can not be registered online"
	markerHKReserved = "This domain is currently not available for registration"
	// KISA answers names reserved for qualified registrants (nic.kr) with
	// this notice and no record; like an unregistered name, there is nothing
	// to show.
	markerKRRestricted = "restricted to specifically qualified registrants"
)

// notFoundOr classifies a response a parser could not read a record from:
// ErrDomainNotFound when it carries one of the registry's not-found markers,
// ErrUnrecognizedResponse (with the first line, for the logs) otherwise.
// Treating every unreadable answer as not-found would turn a rate-limit
// notice into a cached 404 for a name that is in fact registered.
func notFoundOr(response string, markers ...string) error {
	lower := strings.ToLower(response)
	for _, m := range markers {
		if strings.Contains(lower, strings.ToLower(m)) {
			return utils.ErrDomainNotFound
		}
	}
	first, _, _ := strings.Cut(strings.TrimSpace(response), "\n")
	return fmt.Errorf("%w: %.120q", ErrUnrecognizedResponse, strings.TrimSpace(first))
}

// newDomainInfo seeds a DomainInfo with the v2 invariants shared by every
// WHOIS parser: the object class discriminator and the queried name (already
// punycode-lowercased by the handler).
func newDomainInfo(domain string) model.DomainInfo {
	return model.DomainInfo{
		ObjectClassName: model.ObjectClassDomain,
		LdhName:         strings.ToLower(domain),
	}
}

// normDate converts a registry date to RFC 3339 UTC (or RFC 3339 full-date
// when no time of day is present), interpreting zone-less timestamps in loc.
// Unrecognized formats are passed through unchanged rather than dropped.
func normDate(s string, loc *time.Location) string {
	s = strings.TrimSpace(reTZSuffix.ReplaceAllString(s, ""))
	out, _ := model.NormalizeDate(s, loc)
	return out
}

// secureDNSFromString maps a registry's DNSSEC field text to the structured
// secureDNS object. Registries phrase the signed state in several ways.
func secureDNSFromString(s string) *model.SecureDNS {
	v := strings.ToLower(strings.TrimSpace(s))
	signed := strings.HasPrefix(v, "signed") || v == "yes" || v == "active" || v == "valid"
	return &model.SecureDNS{DelegationSigned: signed}
}

// parseDSRecord parses a textual DS record ("keyTag algorithm digestType
// digest...") into a structured DSData. Returns false when the text does not
// follow that shape.
func parseDSRecord(raw string) (model.DSData, bool) {
	fields := strings.Fields(raw)
	if len(fields) < 4 {
		return model.DSData{}, false
	}
	keyTag, err1 := strconv.Atoi(fields[0])
	alg, err2 := strconv.Atoi(fields[1])
	digestType, err3 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return model.DSData{}, false
	}
	return model.DSData{
		KeyTag:     keyTag,
		Algorithm:  alg,
		DigestType: digestType,
		Digest:     strings.Join(fields[3:], ""),
	}, true
}

// attachDSData parses raw DS text into info.SecureDNS.DSData; the signed flag
// is forced on since a DS record implies a signed delegation.
func attachDSData(info *model.DomainInfo, raw string) {
	if info.SecureDNS == nil {
		info.SecureDNS = &model.SecureDNS{}
	}
	info.SecureDNS.DelegationSigned = true
	if ds, ok := parseDSRecord(raw); ok {
		info.SecureDNS.DSData = append(info.SecureDNS.DSData, ds)
	}
}

// lowerAll normalizes nameserver hostnames the way the RDAP path does:
// lowercase, and without the trailing root dot some registries (.ru/.su)
// print as part of an FQDN.
func lowerAll(in []string) []string {
	for i, s := range in {
		in[i] = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	}
	return in
}

func ParseWhoisResponseCN(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	domainInfo := newDomainInfo(domain)

	// 解析创建日期（CNNIC 时间为北京时间，转换为 UTC）
	matchCreationDate := reCNCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], zoneCST)
	}

	// 解析过期日期
	matchExpiryDate := reCNExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], zoneCST)
	}

	// 解析名称服务器
	matchNameServers := reCNNameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = match[1]
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reCNDNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析注册商
	matchRegistrar := reCNRegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = matchRegistrar[1]
	}

	// 解析域名状态
	matchDomainStatuses := reCNDomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = match[1]
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerCN, markerCNReserved)
	}

	return domainInfo, nil
}

func ParseWhoisResponseHK(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// Normalize CRLF so the blank-line-terminated nameserver block regex matches.
	response = strings.ReplaceAll(response, "\r", "")

	// 解析创建日期（HKIRC 只给日期，保持 RFC 3339 full-date）
	matchCreationDate := reHKCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], nil)
	}

	// 解析过期日期
	matchExpiryDate := reHKExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], nil)
	}

	// 解析名称服务器
	matchNameServers := reHKNameServer.FindStringSubmatch(response)
	if len(matchNameServers) > 1 {
		nameServers := strings.Split(strings.TrimSpace(matchNameServers[1]), "\n")
		domainInfo.Nameservers = lowerAll(nameServers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reHKDNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析注册商
	matchRegistrar := reHKRegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = matchRegistrar[1]
	}

	// 解析域名状态
	matchDomainStatus := reHKDomainStatus.FindStringSubmatch(response)
	if len(matchDomainStatus) > 1 {
		domainInfo.Status = model.CleanStatus([]string{matchDomainStatus[1]})
	}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerHK, markerHKReserved)
	}

	return domainInfo, nil
}

func ParseWhoisResponseTW(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// Normalize CRLF so the blank-line-terminated nameserver block regex matches.
	response = strings.ReplaceAll(response, "\r", "")

	// 解析注册商
	matchRegistrar := reTWRegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = strings.TrimSpace(matchRegistrar[1])
	}

	// 解析域名状态
	matchDomainStatuses := reTWDomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = strings.TrimSpace(match[1])
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 解析创建日期（TWNIC 时间为台北时间，转换为 UTC）
	matchCreationDate := reTWCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], zoneCST)
	}

	// 解析过期日期
	matchExpiryDate := reTWExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], zoneCST)
	}

	// 解析名称服务器
	matchNameServers := reTWNameServer.FindStringSubmatch(response)
	if len(matchNameServers) > 1 {
		servers := strings.Split(strings.TrimSpace(matchNameServers[1]), "\n")
		domainInfo.Nameservers = lowerAll(servers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reTWDNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerTW)
	}

	return domainInfo, nil
}

func ParseWhoisResponseSO(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// The registry answers with CRLF line endings; without this every "(.*)"
	// capture keeps a trailing \r (registrar, IANA ID) and the " <<<" suffix
	// on the database timestamp is never stripped, so it fails to normalize.
	response = strings.ReplaceAll(response, "\r", "")

	// 解析注册商
	matchRegistrar := reSORegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = matchRegistrar[1]
	}

	// 解析域名状态
	matchDomainStatuses := reSODomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = match[1]
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 解析 Registrar IANA ID
	matchRegistrarIANAID := reSORegistrarIANAID.FindStringSubmatch(response)
	if len(matchRegistrarIANAID) > 1 {
		domainInfo.RegistrarIANAID = matchRegistrarIANAID[1]
	}

	// 解析创建日期
	matchCreationDate := reSOCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], time.UTC)
	}

	// 解析过期日期
	matchExpiryDate := reSOExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], time.UTC)
	}

	// 解析更新日期
	matchUpdatedDate := reSOUpdatedDate.FindStringSubmatch(response)
	if len(matchUpdatedDate) > 1 {
		domainInfo.LastChangedDate = normDate(matchUpdatedDate[1], time.UTC)
	}

	// 解析名称服务器
	matchNameServers := reSONameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = match[1]
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reSODNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析 DNSSEC DS Data
	matchDNSSecDSData := reSODNSSecDSData.FindStringSubmatch(response)
	if len(matchDNSSecDSData) > 1 {
		attachDSData(&domainInfo, matchDNSSecDSData[1])
	}

	// 解析数据库更新时间
	matchLastUpdateOfRDAPDB := reSOLastUpdateOfRDAPDB.FindStringSubmatch(response)
	if len(matchLastUpdateOfRDAPDB) > 1 {
		domainInfo.LastUpdateOfRdapDb = normDate(strings.TrimSuffix(matchLastUpdateOfRDAPDB[1], " <<<"), time.UTC)
	}

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerICANN)
	}

	return domainInfo, nil
}

func ParseWhoisResponseRU(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	domainInfo := newDomainInfo(domain)

	// 解析注册商
	matchRegistrar := reRURegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = strings.TrimSpace(matchRegistrar[1])
	}

	// 解析创建日期
	matchCreationDate := reRUCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], time.UTC)
	}

	// 解析过期日期
	matchExpiryDate := reRUExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], time.UTC)
	}

	// 解析名称服务器
	matchNameServers := reRUNameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = match[1]
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析域名状态
	matchDomainStatuses := reRUDomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		// 所有状态写在同一行，以逗号分隔："REGISTERED, DELEGATED, VERIFIED"
		var statuses []string
		for _, match := range matchDomainStatuses {
			statuses = append(statuses, strings.Split(match[1], ",")...)
		}
		domainInfo.Status = model.CleanStatus(statuses)
	}

	// 解析数据库更新时间
	matchLastUpdateOfRDAPDB := reRULastUpdateOfRDAPDB.FindStringSubmatch(response)
	if len(matchLastUpdateOfRDAPDB) > 1 {
		domainInfo.LastUpdateOfRdapDb = normDate(matchLastUpdateOfRDAPDB[1], time.UTC)
	}

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerRU)
	}

	return domainInfo, nil
}

func ParseWhoisResponseSB(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// The registry answers with CRLF line endings; without this every "(.*)"
	// capture keeps a trailing \r (registrar, IANA ID) and the " <<<" suffix
	// on the database timestamp is never stripped, so it fails to normalize.
	response = strings.ReplaceAll(response, "\r", "")

	// 解析创建日期
	matchCreationDate := reSBCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], time.UTC)
	}

	// 解析过期日期
	matchExpiryDate := reSBExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], time.UTC)
	}

	// 解析更新日期
	matchUpdatedDate := reSBUpdatedDate.FindStringSubmatch(response)
	if len(matchUpdatedDate) > 1 {
		domainInfo.LastChangedDate = normDate(matchUpdatedDate[1], time.UTC)
	}

	// 解析名称服务器
	matchNameServers := reSBNameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = match[1]
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reSBDNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析注册商
	matchRegistrar := reSBRegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = matchRegistrar[1]
	}

	// 解析域名状态
	matchDomainStatuses := reSBDomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = match[1]
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 解析 Registrar IANA ID
	matchRegistrarIANAID := reSBRegistrarIANAID.FindStringSubmatch(response)
	if len(matchRegistrarIANAID) > 1 {
		domainInfo.RegistrarIANAID = matchRegistrarIANAID[1]
	}

	// 解析 DNSSEC DS Data
	matchDNSSecDSData := reSBDNSSecDSData.FindStringSubmatch(response)
	if len(matchDNSSecDSData) > 1 {
		attachDSData(&domainInfo, matchDNSSecDSData[1])
	}

	// 解析数据库更新时间
	matchLastUpdateOfRDAPDB := reSBLastUpdateOfRDAPDB.FindStringSubmatch(response)
	if len(matchLastUpdateOfRDAPDB) > 1 {
		domainInfo.LastUpdateOfRdapDb = normDate(strings.TrimSuffix(matchLastUpdateOfRDAPDB[1], " <<<"), time.UTC)
	}

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerICANN)
	}

	return domainInfo, nil
}

func ParseWhoisResponseMO(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// Normalize CRLF so the blank-line-terminated nameserver block regex matches.
	response = strings.ReplaceAll(response, "\r", "")

	// Parse creation date (MONIC local time is UTC+8)
	matchCreationDate := reMOCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], zoneCST)
	}

	// Parse expiry date
	matchExpiryDate := reMOExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], zoneCST)
	}

	// Parse name servers
	matchNameServers := reMONameServer.FindStringSubmatch(response)
	if len(matchNameServers) > 1 {
		nameServers := strings.Split(strings.TrimSpace(matchNameServers[1]), "\n")
		domainInfo.Nameservers = lowerAll(nameServers)
	}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	if domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerMO)
	}

	return domainInfo, nil
}

func ParseWhoisResponseAU(response string, domain string) (model.DomainInfo, error) {
	domainInfo := newDomainInfo(domain)

	// 清理响应数据
	cleanedResponse := strings.ReplaceAll(response, "\r", "")

	// 解析创建日期
	matchCreationDate := reAUCreationDate.FindStringSubmatch(cleanedResponse)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], time.UTC)
	}

	// 解析过期日期
	matchExpiryDate := reAUExpiryDate.FindStringSubmatch(cleanedResponse)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], time.UTC)
	}

	// 解析更新日期
	matchUpdatedDate := reAUUpdatedDate.FindStringSubmatch(cleanedResponse)
	if len(matchUpdatedDate) > 1 {
		domainInfo.LastChangedDate = normDate(matchUpdatedDate[1], time.UTC)
	}

	// 解析名称服务器
	matchNameServers := reAUNameServer.FindAllStringSubmatch(cleanedResponse, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = match[1]
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reAUDNSSEC.FindStringSubmatch(cleanedResponse)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析注册商
	matchRegistrar := reAURegistrar.FindStringSubmatch(cleanedResponse)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = strings.TrimSpace(matchRegistrar[1])
	}

	// 解析域名状态
	matchDomainStatuses := reAUDomainStatus.FindAllStringSubmatch(cleanedResponse, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = strings.TrimSpace(match[1])
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 注册商 IANA ID 在给定示例中未提供，若需要解析请确保有正确格式的数据并使用相应正则表达式
	matchRegistrarIANAID := reAURegistrarIANAID.FindStringSubmatch(cleanedResponse)
	if len(matchRegistrarIANAID) > 1 {
		domainInfo.RegistrarIANAID = matchRegistrarIANAID[1]
	}

	// 解析 DNSSEC DS Data
	matchDNSSecDSData := reAUDNSSecDSData.FindStringSubmatch(cleanedResponse)
	if len(matchDNSSecDSData) > 1 {
		attachDSData(&domainInfo, matchDNSSecDSData[1])
	}

	// 解析 Last update of WHOIS database
	matchLastUpdateOfRDAPDB := reAULastUpdateOfRDAPDB.FindStringSubmatch(cleanedResponse)
	if len(matchLastUpdateOfRDAPDB) > 1 {
		domainInfo.LastUpdateOfRdapDb = normDate(matchLastUpdateOfRDAPDB[1], time.UTC)
	}

	if domainInfo.Registrar == "" {
		return model.DomainInfo{}, notFoundOr(response, markerAU)
	}

	return domainInfo, nil
}

func ParseWhoisResponseSG(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	domainInfo := newDomainInfo(domain)

	// 解析创建日期（SGNIC 时间为新加坡时间，转换为 UTC）
	matchCreationDate := reSGCreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(strings.TrimRight(matchCreationDate[1], "\r"), zoneSGT)
	}

	// 解析过期日期
	matchExpiryDate := reSGExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(strings.TrimRight(matchExpiryDate[1], "\r"), zoneSGT)
	}

	// 解析更新日期
	matchUpdatedDate := reSGUpdatedDate.FindStringSubmatch(response)
	if len(matchUpdatedDate) > 1 {
		domainInfo.LastChangedDate = normDate(strings.TrimRight(matchUpdatedDate[1], "\r"), zoneSGT)
	}

	// 解析名称服务器
	matchNameServers := reSGNameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = strings.TrimRight(match[1], "\r")
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reSGDNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(strings.TrimRight(matchDNSSEC[1], "\r\t"))
	}

	// 解析注册商
	matchRegistrar := reSGRegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = strings.TrimRight(matchRegistrar[1], "\r")
	}

	// 解析域名状态
	matchDomainStatuses := reSGDomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = strings.TrimRight(match[1], "\r")
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerSG)
	}

	return domainInfo, nil
}

func ParseWhoisResponseLA(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	domainInfo := newDomainInfo(domain)

	// 解析注册商
	matchRegistrar := reLARegistrar.FindStringSubmatch(response)
	if len(matchRegistrar) > 1 {
		domainInfo.Registrar = strings.TrimSpace(matchRegistrar[1])
	}

	// 解析 Registrar IANA ID
	matchRegistrarIANAID := reLARegistrarIANAID.FindStringSubmatch(response)
	if len(matchRegistrarIANAID) > 1 {
		ianaID := strings.TrimSpace(matchRegistrarIANAID[1])
		if ianaID != "" {
			domainInfo.RegistrarIANAID = ianaID
		}
	}

	// 解析域名状态
	matchDomainStatuses := reLADomainStatus.FindAllStringSubmatch(response, -1)
	if len(matchDomainStatuses) > 0 {
		domainInfo.Status = make([]string, len(matchDomainStatuses))
		for i, match := range matchDomainStatuses {
			domainInfo.Status[i] = strings.TrimSpace(match[1])
		}
		domainInfo.Status = model.CleanStatus(domainInfo.Status)
	}

	// 解析创建日期
	matchCreationDate := reLACreationDate.FindStringSubmatch(response)
	if len(matchCreationDate) > 1 {
		domainInfo.RegistrationDate = normDate(matchCreationDate[1], time.UTC)
	}

	// 解析过期日期
	matchExpiryDate := reLAExpiryDate.FindStringSubmatch(response)
	if len(matchExpiryDate) > 1 {
		domainInfo.ExpirationDate = normDate(matchExpiryDate[1], time.UTC)
	}

	// 解析更新日期
	matchUpdatedDate := reLAUpdatedDate.FindStringSubmatch(response)
	if len(matchUpdatedDate) > 1 {
		domainInfo.LastChangedDate = normDate(matchUpdatedDate[1], time.UTC)
	}

	// 解析名称服务器
	matchNameServers := reLANameServer.FindAllStringSubmatch(response, -1)
	if len(matchNameServers) > 0 {
		domainInfo.Nameservers = make([]string, len(matchNameServers))
		for i, match := range matchNameServers {
			domainInfo.Nameservers[i] = strings.TrimSpace(match[1])
		}
		domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)
	}

	// 解析 DNSSEC
	matchDNSSEC := reLADNSSEC.FindStringSubmatch(response)
	if len(matchDNSSEC) > 1 {
		domainInfo.SecureDNS = secureDNSFromString(matchDNSSEC[1])
	}

	// 解析数据库更新时间
	matchLastUpdateOfRDAPDB := reLALastUpdateOfRDAPDB.FindStringSubmatch(response)
	if len(matchLastUpdateOfRDAPDB) > 1 {
		// 去除末尾的 " <<<" 标记
		dbUpdate := strings.TrimSpace(matchLastUpdateOfRDAPDB[1])
		domainInfo.LastUpdateOfRdapDb = normDate(strings.TrimSuffix(dbUpdate, " <<<"), time.UTC)
	}

	// 验证必要字段
	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerICANN)
	}

	return domainInfo, nil
}

// ParseWhoisResponseJP parses WHOIS response for .jp domains (including .co.jp and other variants)
func ParseWhoisResponseJP(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	domainInfo := newDomainInfo(domain)

	// 解析域名 - 尝试两种格式
	name := matchFirstGroup(reJPDomainName, response,
		func() string { return matchFirstGroup(reJPDomainNameAlt, response, nil) })
	if name != "" {
		domainInfo.LdhName = strings.ToLower(name)
	}

	// 解析注册人/组织 - 尝试两种格式。JPRS 本身即注册局兼唯一注册商，
	// whois 不单独披露 registrar，故这是 Registrant 而非 Registrar。
	domainInfo.Registrant = matchFirstGroup(reJPRegistrant, response,
		func() string { return matchFirstGroup(reJPOrganization, response, nil) })

	// 解析名称服务器 - 尝试两种格式
	domainInfo.Nameservers = matchAllFirstGroup(reJPNameServer, response)
	if len(domainInfo.Nameservers) == 0 {
		domainInfo.Nameservers = matchAllFirstGroup(reJPNameServerAlt, response)
	}
	domainInfo.Nameservers = lowerAll(domainInfo.Nameservers)

	// 解析 DNSSEC - 支持 [Signing Key] 和 s. [署名鍵] 两种格式
	domainInfo.SecureDNS = &model.SecureDNS{}
	if signingKeyRaw := extractSigningKey(response); signingKeyRaw != "" {
		attachDSData(&domainInfo, signingKeyRaw)
	}

	// 解析注册日期 (格式: 2001/05/23)
	if dateStr := matchFirstGroup(reJPCreationDate, response, nil); dateStr != "" {
		domainInfo.RegistrationDate = normDate(dateStr, zoneJST)
	}

	// 解析过期日期 - 优先 [有効期限] 字段，再从 [状態] 中提取
	if dateStr := matchFirstGroup(reJPExpiryDate, response, nil); dateStr != "" {
		domainInfo.ExpirationDate = normDate(dateStr, zoneJST)
	}

	// 解析 [状態] - 同时提取过期日期(如有)和状态文本
	var statuses []string
	if statusStr := matchFirstGroup(reJPStatus, response, nil); statusStr != "" {
		// 从状态中提取过期日期 (适用于 co.jp: "Connected (2026/10/31)")
		if domainInfo.ExpirationDate == "" {
			if matchExpiry := reJPExpiryInStatus.FindStringSubmatch(statusStr); len(matchExpiry) > 1 {
				domainInfo.ExpirationDate = normDate(matchExpiry[1], zoneJST)
			}
		}
		// 清理状态文本（移除日期部分）
		statusClean := strings.TrimSpace(reJPExpiryInStatus.ReplaceAllString(statusStr, ""))
		if statusClean != "" {
			statuses = append(statuses, statusClean)
		}
	}

	// 解析锁定状态
	for _, match := range reJPLockStatus.FindAllStringSubmatch(response, -1) {
		if len(match) > 1 {
			statuses = append(statuses, strings.TrimSpace(match[1]))
		}
	}
	if len(statuses) > 0 {
		domainInfo.Status = model.CleanStatus(statuses)
	}

	// 解析最终更新时间 (格式: 2025/06/01 01:05:04 (JST))
	if dateStr := matchFirstGroup(reJPUpdatedDate, response, nil); dateStr != "" {
		domainInfo.LastChangedDate = normDate(dateStr, zoneJST)
	}

	// 设置数据库更新时间为当前时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	// JPRS leaves the registration date empty for older organizational names
	// (nic.ad.jp, u-tokyo.ac.jp) and both dates empty for reserved ones
	// (example.co.jp), so missing dates alone don't make a reply unreadable:
	// the name plus the last-update line, which closes the record in both
	// layouts, is a complete record too.
	hasDates := domainInfo.RegistrationDate != "" && domainInfo.ExpirationDate != ""
	isRecord := name != "" && domainInfo.LastChangedDate != ""
	if !hasDates && !isRecord {
		return model.DomainInfo{}, notFoundOr(response, markerJP)
	}

	return domainInfo, nil
}

// ParseWhoisResponseEU parses EURid (.eu) WHOIS responses. The port-43
// service discloses no dates, contacts or EPP status — only the registrar,
// the name servers (with optional glue addresses) and the DNSSEC public keys.
func ParseWhoisResponseEU(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	// 未注册域名返回 "Status: AVAILABLE"
	if status := matchFirstGroup(reEUStatus, response, nil); strings.EqualFold(status, "AVAILABLE") {
		return model.DomainInfo{}, utils.ErrDomainNotFound
	}

	domainInfo := newDomainInfo(domain)

	// 解析注册商（Registrar 块内的 Name 行）
	domainInfo.Registrar = matchFirstGroup(reEURegistrarName, response, nil)

	// 解析域名服务器：块内每行形如 "ns1.eurid.eu (185.36.4.252)"，
	// 去掉胶水记录地址并去重（同一主机的 v4/v6 各占一行）
	if m := reEUNameServers.FindStringSubmatch(response); len(m) > 1 {
		seen := make(map[string]struct{})
		for line := range strings.SplitSeq(m[1], "\n") {
			host := strings.TrimSpace(line)
			if i := strings.Index(host, " ("); i >= 0 {
				host = host[:i]
			}
			host = strings.ToLower(strings.TrimSpace(host))
			if host == "" {
				continue
			}
			if _, dup := seen[host]; dup {
				continue
			}
			seen[host] = struct{}{}
			domainInfo.Nameservers = append(domainInfo.Nameservers, host)
		}
	}

	// 解析 DNSSEC：已签名时响应携带 "Keys:" 公钥块，未签名时整块缺失
	domainInfo.SecureDNS = &model.SecureDNS{DelegationSigned: reEUKeys.MatchString(response)}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	if domainInfo.Registrar == "" {
		return model.DomainInfo{}, notFoundOr(response)
	}

	return domainInfo, nil
}

// ParseWhoisResponseKR parses KISA/KRNIC (.kr / .한국) WHOIS responses,
// reading the "# ENGLISH" half of the bilingual output. Dates are local
// Korean dates without a time of day ("2007. 02. 28.").
func ParseWhoisResponseKR(response string, domain string) (model.DomainInfo, error) {
	// Registries answering with CRLF would otherwise leave a "\r" on
	// every value captured up to the end of a line.
	response = strings.ReplaceAll(response, "\r", "")
	// 未注册域名（韩英双语提示）
	if strings.Contains(response, "The requested domain was not found in the Registry or Registrar") {
		return model.DomainInfo{}, utils.ErrDomainNotFound
	}

	// 只解析英文段，避免韩文段的同名字段（如 "DNSSEC : 미서명"）先被匹配
	if idx := strings.Index(response, "# ENGLISH"); idx >= 0 {
		response = response[idx:]
	}

	domainInfo := newDomainInfo(domain)

	// 解析注册/变更/过期日期（日期无时分秒，直接归一为 YYYY-MM-DD）
	if dateStr := matchFirstGroup(reKRCreationDate, response, nil); dateStr != "" {
		domainInfo.RegistrationDate = normDate(dateStr, nil)
	}
	if dateStr := matchFirstGroup(reKRUpdatedDate, response, nil); dateStr != "" {
		domainInfo.LastChangedDate = normDate(dateStr, nil)
	}
	if dateStr := matchFirstGroup(reKRExpiryDate, response, nil); dateStr != "" {
		domainInfo.ExpirationDate = normDate(dateStr, nil)
	}

	// 解析注册商，去掉附带的网址（"Gabia, Inc.(http://www.gabia.co.kr)"）
	registrar := matchFirstGroup(reKRRegistrar, response, nil)
	if i := strings.Index(registrar, "(http"); i >= 0 {
		registrar = strings.TrimSpace(registrar[:i])
	}
	domainInfo.Registrar = registrar

	// 解析域名服务器（Primary/Secondary Name Server 块中的 Host Name 行）
	domainInfo.Nameservers = lowerAll(matchAllFirstGroup(reKRNameServer, response))

	// 解析 DNSSEC（"signed" / "unsigned"）
	if dnssec := matchFirstGroup(reKRDNSSEC, response, nil); dnssec != "" {
		domainInfo.SecureDNS = secureDNSFromString(dnssec)
	}

	// 设置数据库更新时间为数据处理时间
	domainInfo.LastUpdateOfRdapDb = time.Now().UTC().Format(time.RFC3339)

	// 注册资格受限的域名（如 nic.kr）不返回任何字段，与未注册同样处理；
	// 其他缺字段的响应（限流、维护等）不当作未注册
	if domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerKRRestricted)
	}

	return domainInfo, nil
}

// matchFirstGroup 返回正则第一个捕获组的 TrimSpace 结果，未匹配时调用 fallback
func matchFirstGroup(re *regexp.Regexp, s string, fallback func() string) string {
	if m := re.FindStringSubmatch(s); len(m) > 1 {
		if v := strings.TrimSpace(m[1]); v != "" {
			return v
		}
	}
	if fallback != nil {
		return fallback()
	}
	return ""
}

// matchAllFirstGroup 返回正则所有匹配的第一个捕获组
func matchAllFirstGroup(re *regexp.Regexp, s string) []string {
	matches := re.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return nil
	}
	var results []string
	for _, m := range matches {
		if v := strings.TrimSpace(m[1]); v != "" {
			results = append(results, v)
		}
	}
	return results
}

// extractSigningKey 从 JP WHOIS 响应中提取 DNSSEC 签名数据
func extractSigningKey(response string) string {
	// 支持 [Signing Key] 和 s. [署名鍵] 两种标签
	var afterKey string
	if _, after, ok := strings.Cut(response, "[Signing Key]"); ok {
		afterKey = after
	} else if _, after, ok := strings.Cut(response, "s. [署名鍵]"); ok {
		afterKey = after
	} else {
		return ""
	}

	// 找到下一个字段或空行作为结束边界
	endIdx := len(afterKey)
	if i := strings.Index(afterKey, "\n\n"); i != -1 {
		endIdx = i
	}
	if i := strings.Index(afterKey, "\n["); i != -1 && i < endIdx {
		endIdx = i
	}

	// 清理格式：移除括号、换行，压缩空格
	raw := afterKey[:endIdx]
	raw = strings.NewReplacer("(", "", ")", "", "\n", " ", "\t", " ").Replace(raw)
	return strings.TrimSpace(reMultiSpace.ReplaceAllString(raw, " "))
}
