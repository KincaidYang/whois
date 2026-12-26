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
	zoneCST = time.FixedZone("CST", 8*3600) // .cn .mo (China Standard Time)
	zoneJST = time.FixedZone("JST", 9*3600) // .jp
)

// 预编译正则表达式（所有解析器共享，避免每次调用重复编译）
//
// Every label is anchored to the start of its line. Records also carry text
// the registrant chose (names, addresses), and a label inside such a value
// must not be read as a field of its own.
var (
	// CN / xn--fiqs8s / xn--fiqz9s
	reCNCreationDate = regexp.MustCompile(`(?m)^Registration Time: (.*)`)
	reCNExpiryDate   = regexp.MustCompile(`(?m)^Expiration Time: (.*)`)
	reCNNameServer   = regexp.MustCompile(`(?m)^Name Server: (.*)`)
	reCNDNSSEC       = regexp.MustCompile(`(?m)^DNSSEC: (.*)`)
	reCNRegistrar    = regexp.MustCompile(`(?m)^Sponsoring Registrar: (.*)`)
	reCNDomainStatus = regexp.MustCompile(`(?m)^Domain Status: (.*)`)

	// HK / xn--j6w193g
	reHKCreationDate = regexp.MustCompile(`(?m)^Domain Name Commencement Date: (.*)`)
	reHKExpiryDate   = regexp.MustCompile(`(?m)^Expiry Date: (.*)`)
	reHKNameServer   = regexp.MustCompile(`(?m)^Name Servers Information:\s*\n\n((?:.+\n)+)`)
	// HKIRC prints the value indented on the line after the label.
	reHKDNSSEC       = regexp.MustCompile(`(?m)^DNSSEC:[ \t]*(?:\n[ \t]+)?(\S+)`)
	reHKRegistrar    = regexp.MustCompile(`(?m)^Registrar Name: (.*)`)
	reHKDomainStatus = regexp.MustCompile(`(?m)^Domain Status: (.*)`)

	// SO
	reSORegistrar          = regexp.MustCompile(`(?m)^Registrar: (.*)`)
	reSODomainStatus       = regexp.MustCompile(`(?m)^Domain Status: (.*)`)
	reSOUpdatedDate        = regexp.MustCompile(`(?m)^Updated Date: (.*)`)
	reSORegistrarIANAID    = regexp.MustCompile(`(?m)^Registrar IANA ID: (.*)`)
	reSOCreationDate       = regexp.MustCompile(`(?m)^Creation Date: (.*)`)
	reSOExpiryDate         = regexp.MustCompile(`(?m)^Registry Expiry Date: (.*)`)
	reSONameServer         = regexp.MustCompile(`(?m)^Name Server: (.*)`)
	reSODNSSEC             = regexp.MustCompile(`(?m)^DNSSEC: (.*)`)
	reSODNSSecDSData       = regexp.MustCompile(`(?m)^DNSSEC DS Data: (.*)`)
	reSOLastUpdateOfRDAPDB = regexp.MustCompile(`(?m)^(?:>>> )?Last update of WHOIS database: (.*)`)

	// RU / SU
	reRURegistrar          = regexp.MustCompile(`(?m)^registrar: (.*)`)
	reRUCreationDate       = regexp.MustCompile(`(?m)^created:[ \t]+(.*)`)
	reRUExpiryDate         = regexp.MustCompile(`(?m)^paid-till:[ \t]+(.*)`)
	reRUNameServer         = regexp.MustCompile(`(?m)^nserver:[ \t]+(\S+)`) // the host only, not its glue addresses
	reRUDomainStatus       = regexp.MustCompile(`(?m)^state:[ \t]+(.*)`)
	reRULastUpdateOfRDAPDB = regexp.MustCompile(`(?m)^Last updated on (.*)`)

	// SB
	reSBCreationDate       = regexp.MustCompile(`(?m)^Creation Date: (.*)`)
	reSBExpiryDate         = regexp.MustCompile(`(?m)^Registry Expiry Date: (.*)`)
	reSBNameServer         = regexp.MustCompile(`(?m)^Name Server: (.*)`)
	reSBDNSSEC             = regexp.MustCompile(`(?m)^DNSSEC: (.*)`)
	reSBRegistrar          = regexp.MustCompile(`(?m)^Registrar: (.*)`)
	reSBDomainStatus       = regexp.MustCompile(`(?m)^Domain Status: (.*)`)
	reSBUpdatedDate        = regexp.MustCompile(`(?m)^Updated Date: (.*)`)
	reSBRegistrarIANAID    = regexp.MustCompile(`(?m)^Registrar IANA ID: (.*)`)
	reSBDNSSecDSData       = regexp.MustCompile(`(?m)^DNSSEC DS Data: (.*)`)
	reSBLastUpdateOfRDAPDB = regexp.MustCompile(`(?m)^(?:>>> )?Last update of WHOIS database: (.*)`)

	// MO
	reMOCreationDate = regexp.MustCompile(`(?m)^Record created on (.*)`)
	reMOExpiryDate   = regexp.MustCompile(`(?m)^Record expires on (.*)`)
	reMONameServer   = regexp.MustCompile(`(?m)^Domain name servers:\s*\n\s*-+\n((?:.+\n)+)`)

	// LA
	reLARegistrar          = regexp.MustCompile(`(?m)^Registrar:[ \t]+(.+)`)
	reLARegistrarIANAID    = regexp.MustCompile(`(?m)^Registrar IANA ID:[ \t]*(.*)`)
	reLADomainStatus       = regexp.MustCompile(`(?m)^Domain Status:[ \t]+(.+)`)
	reLACreationDate       = regexp.MustCompile(`(?m)^Creation Date:[ \t]+(.+)`)
	reLAExpiryDate         = regexp.MustCompile(`(?m)^Registry Expiry Date:[ \t]+(.+)`)
	reLAUpdatedDate        = regexp.MustCompile(`(?m)^Updated Date:[ \t]+(.+)`)
	reLANameServer         = regexp.MustCompile(`(?m)^Name Server:[ \t]+(.+)`)
	reLADNSSEC             = regexp.MustCompile(`(?m)^DNSSEC:[ \t]+(.+)`)
	reLALastUpdateOfRDAPDB = regexp.MustCompile(`(?m)^>>> Last update of WHOIS database:[ \t]+(.+)`)

	// EU (EURid)。port-43 响应不含任何日期与联系人信息（隐私政策），
	// 可提取的字段只有注册商、域名服务器与 DNSSEC 公钥。
	reEURegistrarName = regexp.MustCompile(`(?m)^Registrar:\s*\n\s*Name:[ \t]*(.*)`)
	reEUNameServers   = regexp.MustCompile(`(?ms)^Name servers:\s*\n(.*?)\n\s*\n`)
	reEUStatus        = regexp.MustCompile(`(?m)^Status:[ \t]*(.*)`)
	reEUKeys          = regexp.MustCompile(`\nKeys:\s*\n`)

	// JP WHOIS 预编译正则表达式。标签与值之间只允许空格/制表符：\s 会越过
	// 换行，把空字段读成下一行的内容。
	// 格式1：.jp 域名
	reJPDomainName = regexp.MustCompile(`(?m)^\[Domain Name\][ \t]+(.*)`)
	reJPRegistrant = regexp.MustCompile(`(?m)^\[Registrant\][ \t]+(.*)`)
	reJPNameServer = regexp.MustCompile(`(?m)^\[Name Server\][ \t]+(\S+)`)
	// 格式2：.co.jp 等变体域名
	reJPDomainNameAlt = regexp.MustCompile(`(?m)^a\.\s*\[ドメイン名\][ \t]+(.*)`)
	reJPOrganization  = regexp.MustCompile(`(?m)^g\.\s*\[Organization\][ \t]+(.*)`)
	reJPNameServerAlt = regexp.MustCompile(`(?m)^p\.[ \t]*\[ネームサーバ\][ \t]+(\S+)`)
	// 通用字段
	reJPCreationDate = regexp.MustCompile(`(?m)^\[登録年月日\][ \t]+(.*)`)
	reJPExpiryDate   = regexp.MustCompile(`(?m)^\[有効期限\][ \t]+(.*)`)
	reJPStatus       = regexp.MustCompile(`(?m)^\[状態\][ \t]+(.*)`)
	reJPLockStatus   = regexp.MustCompile(`(?m)^\[ロック状態\][ \t]+(.*)`)
	reJPUpdatedDate  = regexp.MustCompile(`(?m)^\[最終更新\][ \t]+(.*)`)
	reJPSigningKey   = regexp.MustCompile(`(?m)^(?:\[Signing Key\]|s\. \[署名鍵\])`)
	// 工具正则
	reJPExpiryInStatus = regexp.MustCompile(`\((\d{4}/\d{2}/\d{2})\)`)
	reTZSuffix         = regexp.MustCompile(`\s*\([A-Z]+\)\s*$`)
	reMultiSpace       = regexp.MustCompile(`\s+`)
)

// ErrUnrecognizedResponse marks a WHOIS answer that is neither a record the
// parser could read (required fields missing) nor the registry's explicit
// not-found message: a maintenance notice, a changed format, a truncated
// reply, or a rate-limit notice no parser knows. It is not cached, so the next request asks again — unlike
// ErrDomainNotFound, which is a 404 and negative-cached.
var ErrUnrecognizedResponse = errors.New("unrecognized WHOIS response")

// Explicit not-found messages, as the registries send them (each verified
// against a live query for a nonexistent name). Matched case-insensitively at
// the start of a line, see notFoundOr.
const (
	markerCN    = "No matching record"                 // CNNIC (.cn, .中国, .中國)
	markerHK    = "The domain has not been registered" // HKIRC
	markerICANN = "The queried object does not exist"  // .so, .sb, .la (ICANN-style)
	markerRU    = "No entries found"                   // TCI (.ru, .su)
	markerMO    = "No match for"                       // MONIC
	markerJP    = "No match!!"                         // JPRS
	// Names the registry keeps back from registration (gov.cn, www.hk) get a
	// notice instead of a record. Like an unregistered name, there is
	// nothing to show.
	markerCNReserved = "the Domain Name you apply can not be registered online"
	markerHKReserved = "This domain is currently not available for registration"
)

// noticeCNThrottled is the first line of CNNIC's answer to a client that
// queries too fast, sent instead of a record.
const noticeCNThrottled = "Queried interval is too short."

// firstLine returns the first line of a response that is not blank, trimmed.
func firstLine(response string) string {
	first, _, _ := strings.Cut(strings.TrimSpace(response), "\n")
	return strings.TrimSpace(first)
}

// notFoundOr classifies a response a parser could not read a record from:
// ErrDomainNotFound when it carries one of the registry's not-found markers,
// ErrUnrecognizedResponse (with the first line, for the logs) otherwise.
// Treating every unreadable answer as not-found would turn a rate-limit
// notice into a cached 404 for a name that is in fact registered.
//
// A marker only counts at the start of a line (after the "%" some registries
// begin comments with), where the registries print it: anywhere else it may be
// part of a value the registrant chose.
func notFoundOr(response string, markers ...string) error {
	for line := range strings.SplitSeq(response, "\n") {
		if comment, ok := strings.CutPrefix(line, "%"); ok {
			line = strings.TrimLeft(comment, " \t")
		}
		for _, m := range markers {
			if len(line) >= len(m) && strings.EqualFold(line[:len(m)], m) {
				return utils.ErrDomainNotFound
			}
		}
	}
	return fmt.Errorf("%w: %.120q", ErrUnrecognizedResponse, firstLine(response))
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

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		// The whole line has to match, so no text inside a record can be
		// taken for the notice.
		if strings.EqualFold(firstLine(response), noticeCNThrottled) {
			return model.DomainInfo{}, &utils.UpstreamRateLimitedError{}
		}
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

	if domainInfo.Registrar == "" || domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerHK, markerHKReserved)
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
			for status := range strings.SplitSeq(match[1], ",") {
				if status = strings.TrimSpace(status); status != "" {
					statuses = append(statuses, status)
				}
			}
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

	if domainInfo.RegistrationDate == "" || domainInfo.ExpirationDate == "" {
		return model.DomainInfo{}, notFoundOr(response, markerMO)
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
		// As for RDAP: a record for another name is not an answer.
		got, err := utils.DomainToASCII(name)
		if err != nil || !strings.EqualFold(got, domain) {
			return model.DomainInfo{}, fmt.Errorf("%w: describes %.120q, queried %q", ErrUnrecognizedResponse, name, domain)
		}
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

	if domainInfo.Registrar == "" {
		// 未注册域名返回 "Status: AVAILABLE"
		if status := matchFirstGroup(reEUStatus, response, nil); strings.EqualFold(status, "AVAILABLE") {
			return model.DomainInfo{}, utils.ErrDomainNotFound
		}
		return model.DomainInfo{}, notFoundOr(response)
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
	loc := reJPSigningKey.FindStringIndex(response)
	if loc == nil {
		return ""
	}
	afterKey := response[loc[1]:]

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
