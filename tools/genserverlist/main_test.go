package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// tldDataFixture builds a tlds.json body from name → whois_server pairs; a nil
// value is written as JSON null, the way IANA marks a TLD without WHOIS.
func tldDataFixture(t *testing.T, version int, servers map[string]*string) []byte {
	t.Helper()
	type domain struct {
		Name        string  `json:"name"`
		Status      string  `json:"status"`
		WhoisServer *string `json:"whois_server"`
	}
	doc := struct {
		Meta    map[string]any `json:"meta"`
		Domains []domain       `json:"domains"`
	}{Meta: map[string]any{"specversion": version, "source": "https://www.iana.org/domains/root/db"}}
	for name, server := range servers {
		doc.Domains = append(doc.Domains, domain{Name: name, Status: "active", WhoisServer: server})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ptr(s string) *string { return &s }

// TestWhoisServersFromTLDData verifies how tlds.json is read: whois_server is
// the server, and null or empty means the registry has no WHOIS server — an
// answer, so the TLD is left out. Retired TLDs outside the root zone are
// ignored.
func TestWhoisServersFromTLDData(t *testing.T) {
	data := tldDataFixture(t, 1, map[string]*string{
		"cn":          ptr("whois.cnnic.cn"),
		"example":     ptr(" WHOIS.NIC.EXAMPLE "),
		"bridgestone": nil,
		"safety":      ptr(""),
		"xn--fiqs8s":  ptr("cwhois.cnnic.cn"),
		"retired":     ptr("whois.nic.retired"),
	})
	got, err := whoisServersFromTLDData(data, []string{"cn", "example", "bridgestone", "safety", "xn--fiqs8s"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"cn":         "whois.cnnic.cn",
		"example":    "whois.nic.example",
		"xn--fiqs8s": "cwhois.cnnic.cn",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestWhoisServersFromTLDDataRejects verifies the cases that must stop the
// run instead of producing a table: a root-zone TLD with no record would
// otherwise be read as "no server" and deleted, and a different format
// version may have moved the field.
func TestWhoisServersFromTLDDataRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		data []byte
		root []string
		want string
	}{
		"root-zone TLD missing": {tldDataFixture(t, 1, map[string]*string{"cn": ptr("whois.cnnic.cn")}), []string{"cn", "de"}, "1 root-zone TLDs have no record"},
		"other spec version":    {tldDataFixture(t, 2, map[string]*string{"cn": ptr("whois.cnnic.cn")}), []string{"cn"}, "specversion 2"},
		"truncated download":    {[]byte(`{"meta": {"specversion": 1}, "domains": [{"name": "cn"`), []string{"cn"}, ""},
		"not JSON":              {[]byte("<html>"), []string{"cn"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := whoisServersFromTLDData(tc.data, tc.root)
			if err == nil {
				t.Fatalf("expected an error, got %v", got)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestSortByURLThenKey verifies the ordering convention of the generated RDAP
// file: entries are grouped by server URL, so a registry migration is one
// contiguous block in the diff instead of scattered lines.
func TestSortByURLThenKey(t *testing.T) {
	got := sortByURLThenKey(map[string]string{
		"133.0.0.0/8": "https://rdap.apnic.net/",
		"14.0.0.0/8":  "https://rdap.apnic.net/",
		"1.0.0.0/8":   "https://rdap.apnic.net/",
		"41.0.0.0/8":  "https://rdap.afrinic.net/rdap/",
	})
	want := []string{"41.0.0.0/8", "1.0.0.0/8", "133.0.0.0/8", "14.0.0.0/8"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

// TestParseStringMap verifies the map of an existing generated file is read
// back for the diff summary, and that a file that does not exist yet counts as
// an empty map rather than an error.
func TestParseStringMap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "servers.go")
	src := `package serverlist

var other = map[string]string{"ignored": "me"}

var servers = map[string]string{
	"cn": "whois.cnnic.cn",
	"xn--fiqs8s": "whois.cnnic.cn",
}
`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := parseStringMap(path, "servers")
	if err != nil {
		t.Fatalf("parseStringMap: %v", err)
	}
	want := map[string]string{"cn": "whois.cnnic.cn", "xn--fiqs8s": "whois.cnnic.cn"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %v, want %v", got, want)
	}

	missing, err := parseStringMap(filepath.Join(dir, "absent.go"), "servers")
	if err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("missing file returned %v, want an empty map", missing)
	}

	if _, err := parseStringMap(path, "nosuchvar"); err == nil {
		t.Error("expected an error for a variable that is not in the file")
	}
}

// TestWriteCollisions verifies a custom RDAP entry that IANA now publishes
// itself is reported — custom entries override live IANA data, so a stale one
// keeps masking the registry's own answer.
func TestWriteCollisions(t *testing.T) {
	var summary strings.Builder
	custom := map[string]string{
		"de": "https://rdap.denic.de/",
		"io": "https://rdap.donuts.co/rdap/",
		"my": "https://rdap.mynic.my/rdap/",
	}
	fresh := map[string]string{
		"de": "https://rdap.denic.de/",           // redundant: same server
		"io": "https://rdap.identitydigital.se/", // conflicting: different server
	}

	if !writeCollisions(&summary, custom, nil, fresh) {
		t.Fatal("collisions not reported")
	}
	out := summary.String()
	if !strings.Contains(out, "`de`") || !strings.Contains(out, "Now redundant") {
		t.Errorf("redundant entry not reported: %s", out)
	}
	if !strings.Contains(out, "`io`") || !strings.Contains(out, "overrides IANA") {
		t.Errorf("conflicting entry not reported: %s", out)
	}
	if strings.Contains(out, "`my`") {
		t.Errorf("entry IANA still does not publish was reported: %s", out)
	}

	var quiet strings.Builder
	if writeCollisions(&quiet, map[string]string{"my": "https://rdap.mynic.my/rdap/"}, nil, fresh) {
		t.Error("reported a collision for an entry IANA does not publish")
	}
	if quiet.Len() != 0 {
		t.Errorf("wrote %q with nothing to report", quiet.String())
	}
}

// TestWriteCollisionsErrata verifies a custom entry correcting a known IANA
// error stays quiet only while IANA publishes exactly the recorded wrong URL.
func TestWriteCollisionsErrata(t *testing.T) {
	custom := map[string]string{"sn": "https://rdap.nic.sn/"}
	errata := map[string]string{"sn": "https://rdap.nic.sn/whois43/"}

	var quiet strings.Builder
	if writeCollisions(&quiet, custom, errata, map[string]string{"sn": "https://rdap.nic.sn/whois43/"}) || quiet.Len() != 0 {
		t.Errorf("reported a known IANA error: %q", quiet.String())
	}

	for name, ianaURL := range map[string]string{
		"IANA fixed its entry": "https://rdap.nic.sn/",
		"IANA moved elsewhere": "https://rdap.example.sn/",
	} {
		var summary strings.Builder
		if !writeCollisions(&summary, custom, errata, map[string]string{"sn": ianaURL}) {
			t.Errorf("%s: collision not reported", name)
		}
		if !strings.Contains(summary.String(), "`sn`") {
			t.Errorf("%s: sn missing from summary: %s", name, summary.String())
		}
	}
}

// TestWriteDiff verifies the summary names what changed, so the monthly pull
// request can be reviewed without diffing thousands of lines by hand.
func TestWriteDiff(t *testing.T) {
	var summary strings.Builder
	writeDiff(&summary,
		"whois_servers.go",
		map[string]string{"gone": "whois.nic.gone", "moved": "whois.old.example", "same": "whois.same.example"},
		map[string]string{"new": "whois.nic.new", "moved": "whois.new.example", "same": "whois.same.example"},
	)
	out := summary.String()
	for _, want := range []string{
		"3 entries (was 3): 1 added, 1 removed, 1 changed",
		"`new` → whois.nic.new",
		"`gone` (was whois.nic.gone)",
		"`moved`: whois.old.example → whois.new.example",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "`same`") {
		t.Errorf("unchanged entry listed:\n%s", out)
	}

	var unchanged strings.Builder
	writeDiff(&unchanged, "rdap_servers.go", map[string]string{"cn": "x"}, map[string]string{"cn": "x"})
	if !strings.Contains(unchanged.String(), "Unchanged: 1 entries") {
		t.Errorf("unchanged summary = %q", unchanged.String())
	}
}

// TestBuildersDoNotWrite verifies the two builders only render: a run that
// fails partway leaves the existing tables untouched, instead of committing
// whichever one happened to finish first. main writes the rendered files only
// after every build has succeeded, so this is the half of that guarantee that
// can be tested without the network.
func TestBuildersDoNotWrite(t *testing.T) {
	dir := t.TempDir()
	existing := map[string]string{
		"rdap_servers.go": `package serverlist

var compiledRdapServers = map[string]string{
	"cn": "https://rdap.example/",
}
`,
		"whois_servers.go": `package serverlist

var TLDToWhoisServer = map[string]string{
	"cn": "whois.cnnic.cn",
}
`,
	}
	for name, src := range existing {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// A cancelled context fails every fetch, which is the
	// same shape of failure as IANA being unreachable mid-run.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := buildRDAP(ctx, dir); err == nil {
		t.Error("buildRDAP: expected an error when nothing can be fetched")
	}
	if _, err := buildWhois(ctx, dir); err == nil {
		t.Error("buildWhois: expected an error when nothing can be fetched")
	}

	for name, want := range existing {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s was modified by a failed run:\n%s", name, got)
		}
	}
}
