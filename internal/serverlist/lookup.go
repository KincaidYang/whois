package serverlist

import (
	"cmp"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// categories are the four IANA bootstrap registries, as keyed in
// ianaBootstrapURLs.
var categories = []string{"dns", "ipv4", "ipv6", "asn"}

// prefixEntry maps a CIDR prefix to its RDAP server URL. parent is the index
// of the nearest earlier entry whose prefix contains this one, or -1.
type prefixEntry struct {
	prefix netip.Prefix
	parent int
	url    string
}

// asnRangeEntry maps an ASN range to its RDAP server URL. ASNs are uint32
// (RFC 6793 4-byte ASNs go up to 4294967295, which overflows a 32-bit int).
type asnRangeEntry struct {
	lower uint32
	upper uint32
	url   string
}

// serverIndex holds the runtime lookup structures derived from the active server map.
type serverIndex struct {
	servers      map[string]string // full key→URL map (for TLD/domain lookups)
	ipv4List     []prefixEntry     // sorted by address, then prefix length
	ipv6List     []prefixEntry     // sorted by address, then prefix length
	asnRangeList []asnRangeEntry   // sorted by lower bound
}

var (
	mu    sync.RWMutex
	index serverIndex

	// compiledByCategory is compiledRdapServers split by bootstrap category,
	// the table each category falls back to until it is first fetched.
	compiledByCategory = splitByCategory(compiledRdapServers)
)

func init() {
	setActive(nil)
}

// categoryOf returns the bootstrap category a server table key belongs to.
func categoryOf(key string) string {
	if p, err := netip.ParsePrefix(key); err == nil {
		if p.Addr().Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	if _, _, ok := parseASNKey(key); ok {
		return "asn"
	}
	return "dns"
}

// splitByCategory splits a flat server table by bootstrap category.
func splitByCategory(servers map[string]string) map[string]map[string]string {
	out := make(map[string]map[string]string, len(categories))
	for _, c := range categories {
		out[c] = make(map[string]string)
	}
	for k, v := range servers {
		out[categoryOf(k)][k] = v
	}
	return out
}

// parseASNKey parses an ASN key: "N" for one ASN, "N-M" with N <= M for a range.
func parseASNKey(key string) (lower, upper uint32, ok bool) {
	lo, hi, isRange := strings.Cut(key, "-")
	if !isRange {
		hi = lo
	}
	l, err1 := strconv.ParseUint(lo, 10, 32)
	u, err2 := strconv.ParseUint(hi, 10, 32)
	if err1 != nil || err2 != nil || l > u {
		return 0, 0, false
	}
	return uint32(l), uint32(u), true
}

// composeServers builds the active server table: every category from
// fetched if present there, whole, else from the compiled baseline; custom
// entries on top. A category is never mixed from two sources, so an entry
// IANA withdrew or split cannot linger from the baseline.
func composeServers(fetched map[string]map[string]string) map[string]string {
	merged := make(map[string]string, len(compiledRdapServers)+len(customRdapServers))
	for _, c := range categories {
		if data, ok := fetched[c]; ok {
			maps.Copy(merged, data)
		} else {
			maps.Copy(merged, compiledByCategory[c])
		}
	}
	maps.Copy(merged, customRdapServers)
	return merged
}

// setActive rebuilds the index from fetched (see composeServers), swaps it in
// and returns the number of entries.
func setActive(fetched map[string]map[string]string) int {
	merged := composeServers(fetched)
	swapIndex(buildIndex(merged))
	return len(merged)
}

func swapIndex(newIndex serverIndex) {
	mu.Lock()
	index = newIndex
	mu.Unlock()
}

// SetServersForTesting overlays entries (TLDs, CIDR prefixes, ASN ranges) on
// the built-in tables, so tests can route queries to a stand-in upstream; a
// more specific prefix wins over the built-in one it falls in. nil restores
// the built-in tables. Custom entries stay on top.
func SetServersForTesting(entries map[string]string) {
	merged := composeServers(nil)
	maps.Copy(merged, entries)
	maps.Copy(merged, customRdapServers)
	swapIndex(buildIndex(merged))
}

// LookupRdapServer returns the RDAP server URL for a given key (TLD, CIDR, ASN range).
func LookupRdapServer(key string) (string, bool) {
	mu.RLock()
	v, ok := index.servers[key]
	mu.RUnlock()
	return v, ok
}

// buildIndex parses a server map into a serverIndex with sorted lookup structures.
func buildIndex(servers map[string]string) serverIndex {
	idx := serverIndex{
		servers: servers,
	}

	for key, url := range servers {
		if p, err := netip.ParsePrefix(key); err == nil {
			e := prefixEntry{prefix: p.Masked(), url: url}
			if p.Addr().Is4() {
				idx.ipv4List = append(idx.ipv4List, e)
			} else {
				idx.ipv6List = append(idx.ipv6List, e)
			}
		} else if lower, upper, ok := parseASNKey(key); ok {
			// IANA lists some single ASNs on their own ("2043"), not as a
			// range. No TLD is all digits, so a numeric key is always one.
			idx.asnRangeList = append(idx.asnRangeList, asnRangeEntry{lower: lower, upper: upper, url: url})
		}
	}

	linkPrefixes(idx.ipv4List)
	linkPrefixes(idx.ipv6List)
	slices.SortFunc(idx.asnRangeList, func(a, b asnRangeEntry) int {
		return cmp.Compare(a.lower, b.lower)
	})

	return idx
}

// linkPrefixes sorts list by address, then prefix length, and sets each
// entry's parent. Two prefixes either nest or are disjoint, so the entries
// still open on the stack form the chain of prefixes containing the current
// one; an entry that does not overlap the current one ends before it, and
// before everything after it.
func linkPrefixes(list []prefixEntry) {
	slices.SortFunc(list, func(a, b prefixEntry) int {
		if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.prefix.Bits(), b.prefix.Bits())
	})
	var open []int
	for i := range list {
		for len(open) > 0 && !list[open[len(open)-1]].prefix.Overlaps(list[i].prefix) {
			open = open[:len(open)-1]
		}
		list[i].parent = -1
		if len(open) > 0 {
			list[i].parent = open[len(open)-1]
		}
		open = append(open, i)
	}
}

// lookupPrefix returns the URL of the longest prefix in list containing a,
// as RFC 9224 section 5.1 asks when entries overlap. Every prefix containing
// a starts at or before it, so it is the rightmost such entry or one of its
// ancestors; walking up the parent chain, the first that contains a is the
// most specific.
func lookupPrefix(list []prefixEntry, a netip.Addr) (string, bool) {
	i, _ := slices.BinarySearchFunc(list, a, func(e prefixEntry, a netip.Addr) int {
		if e.prefix.Addr().Compare(a) <= 0 {
			return -1
		}
		return 1
	})
	for i--; i >= 0; i = list[i].parent {
		if list[i].prefix.Contains(a) {
			return list[i].url, true
		}
	}
	return "", false
}

// LookupIPKey returns the RDAP server URL for the given IP address: the
// longest matching prefix, found in O(log n) plus the nesting depth.
func LookupIPKey(ip net.IP) (string, bool) {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "", false
	}
	a = a.Unmap()

	mu.RLock()
	defer mu.RUnlock()
	if a.Is4() {
		return lookupPrefix(index.ipv4List, a)
	}
	return lookupPrefix(index.ipv6List, a)
}

// LookupASNKey returns the RDAP server URL for the given ASN number.
// Uses binary search on the pre-sorted range list.
func LookupASNKey(asn uint32) (string, bool) {
	mu.RLock()
	defer mu.RUnlock()

	lo, hi, idx := 0, len(index.asnRangeList)-1, -1
	for lo <= hi {
		mid := (lo + hi) / 2
		if index.asnRangeList[mid].lower <= asn {
			idx = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if idx >= 0 && asn <= index.asnRangeList[idx].upper {
		return index.asnRangeList[idx].url, true
	}
	return "", false
}
