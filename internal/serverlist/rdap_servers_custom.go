package serverlist

// customRdapServers contains supplemental or corrective RDAP server entries
// that are not present in (or differ from) the IANA bootstrap data.
// These entries always take precedence over both the compiled-in baseline
// and any live IANA-fetched data.
//
// Most TLDs listed here support RDAP but are not included in
// https://data.iana.org/rdap/dns.json. The rest correct a wrong IANA entry and
// are also listed in ianaRdapErrata.
var customRdapServers = map[string]string{
	"us": "https://rdap.nic.us/",
	"me": "https://rdap.identitydigital.services/rdap/",
	"co": "https://rdap.registry.co/co/",
	"de": "https://rdap.denic.de/",
	"io": "https://rdap.donuts.co/rdap/",
	"my": "https://rdap.mynic.my/rdap/",
	"sn": "https://rdap.nic.sn/",
	"ac": "https://rdap.identitydigital.services/rdap/",
	"ag": "https://rdap.identitydigital.services/rdap/",
	"bz": "https://rdap.identitydigital.services/rdap/",
	"lc": "https://rdap.identitydigital.services/rdap/",
	"mn": "https://rdap.identitydigital.services/rdap/",
	"sh": "https://rdap.identitydigital.services/rdap/",
	"vc": "https://rdap.identitydigital.services/rdap/",
	"gl": "https://rdap.centralnic.com/gl/",
	"ch": "https://rdap.nic.ch/",
	"li": "https://rdap.nic.li/",
	"so": "https://rdap.nic.so/",
	"sb": "https://rdap.nic.sb/",
}

// ianaRdapErrata records, for each custom entry that corrects IANA, the wrong
// URL IANA publishes. tools/genserverlist reports a custom entry that IANA
// also publishes, and fails the monthly refresh; it stays quiet only while
// IANA still publishes exactly the URL recorded here. Once IANA changes it,
// the entry is reported again, and both lines can be removed.
var ianaRdapErrata = map[string]string{
	// IANA lists https://rdap.nic.sn/whois43/, a gateway that wraps WHOIS
	// text in {"whois43response": "..."}: no rdapConformance, no
	// objectClassName, no ldhName. The RDAP service itself is at the root.
	"sn": "https://rdap.nic.sn/whois43/",
}
