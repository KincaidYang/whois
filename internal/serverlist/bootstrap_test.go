package serverlist

import (
	"maps"
	"net"
	"testing"
)

// TestCommitBootstrapLastKnownGood verifies that a category whose refresh
// fails keeps serving its most recent successful fetch instead of reverting
// to the compiled baseline, and that outcomes are labelled correctly.
func TestCommitBootstrapLastKnownGood(t *testing.T) {
	t.Cleanup(func() { setActive(nil) })

	lastGood := make(map[string]map[string]string)

	// Round 1: both categories fetch successfully. The zzlkg TLD exists only
	// in the fetched data, never in the compiled baseline, so its survival
	// proves last-known-good retention.
	round1 := map[string]map[string]string{
		"dns":  {"zzlkg": "https://round1.example/rdap/"},
		"ipv4": {"192.0.2.0/24": "https://round1.example/rdap/"},
	}
	outcome, entries := commitBootstrap(lastGood, round1, nil)
	if want := len(composeServers(round1)); outcome != "success" || entries != want {
		t.Fatalf("round 1: outcome=%q entries=%d, want success/%d", outcome, entries, want)
	}

	// Round 2: dns fails, ipv4 fetches fresh data.
	outcome, entries = commitBootstrap(lastGood, map[string]map[string]string{
		"ipv4": {"192.0.2.0/24": "https://round2.example/rdap/"},
	}, []string{"dns"})
	if outcome != "partial" || entries != len(composeServers(round1)) {
		t.Fatalf("round 2: outcome=%q entries=%d, want partial/%d", outcome, entries, len(composeServers(round1)))
	}
	if url, ok := LookupRdapServer("zzlkg"); !ok || url != "https://round1.example/rdap/" {
		t.Errorf("failed dns category: zzlkg = %q, %v; want round-1 last-known-good data", url, ok)
	}
	if url, ok := LookupRdapServer("192.0.2.0/24"); !ok || url != "https://round2.example/rdap/" {
		t.Errorf("refreshed ipv4 category: got %q, %v; want round-2 data", url, ok)
	}

	// Round 3: everything fails; the index must be left untouched.
	outcome, entries = commitBootstrap(lastGood, map[string]map[string]string{}, []string{"dns", "ipv4", "ipv6", "asn"})
	if outcome != "failure" || entries != 0 {
		t.Fatalf("round 3: outcome=%q entries=%d, want failure/0", outcome, entries)
	}
	if url, ok := LookupRdapServer("zzlkg"); !ok || url != "https://round1.example/rdap/" {
		t.Errorf("total failure: zzlkg = %q, %v; want index untouched", url, ok)
	}
}

// TestCommitBootstrapReplacesCategory checks a fetched category replaces the
// compiled one whole: an entry IANA withdrew is gone, and when a /8 is split
// into two /9s, an address in it always resolves to the new server (merging
// key by key used to leave the old /8 beside them, and which one a lookup
// found depended on map iteration order).
func TestCommitBootstrapReplacesCategory(t *testing.T) {
	t.Cleanup(func() { setActive(nil) })
	old, ok := compiledRdapServers["1.0.0.0/8"]
	if !ok {
		t.Fatal("compiled table has no 1.0.0.0/8")
	}

	ipv4 := maps.Clone(compiledByCategory["ipv4"])
	delete(ipv4, "1.0.0.0/8")
	ipv4["1.0.0.0/9"] = "https://low.example/"
	ipv4["1.128.0.0/9"] = "https://high.example/"
	delete(ipv4, "41.0.0.0/8") // withdrawn

	for range 20 { // the old merge failed in about half of the rebuilds
		if outcome, _ := commitBootstrap(map[string]map[string]string{}, map[string]map[string]string{"ipv4": ipv4}, nil); outcome != "success" {
			t.Fatalf("outcome = %q", outcome)
		}
		for ip, want := range map[string]string{"1.0.0.1": "https://low.example/", "1.200.0.1": "https://high.example/"} {
			if got, ok := LookupIPKey(net.ParseIP(ip)); !ok || got != want {
				t.Fatalf("%s: got %q, %v; want %q (the replaced /8 points at %q)", ip, got, ok, want, old)
			}
		}
		if got, ok := LookupIPKey(net.ParseIP("41.0.0.1")); ok {
			t.Fatalf("41.0.0.1: withdrawn prefix still resolves to %q", got)
		}
		if _, ok := LookupRdapServer("1.0.0.0/8"); ok {
			t.Fatal("replaced 1.0.0.0/8 still in the table")
		}
	}
	// Other categories still come from the compiled table.
	if got, _ := LookupRdapServer("com"); got != compiledRdapServers["com"] {
		t.Errorf("com = %q, want the compiled entry", got)
	}
}
