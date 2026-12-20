package serverlist

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestFetchBootstrapParsesServices(t *testing.T) {
	body := `{"version":"1.0","services":[
		[["com","NET"],["http://insecure.example/","https://secure.example/rdap/"]],
		[["httponly"],["http://plain.example/"]],
		[["co.uk"],["https://two-labels.example/"]]
	]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	got, err := fetchBootstrap(context.Background(), srv.Client(), "dns", srv.URL)
	if err != nil {
		t.Fatalf("fetchBootstrap: %v", err)
	}

	want := map[string]string{
		"com":      "https://secure.example/rdap/", // HTTPS preferred over first URL
		"net":      "https://secure.example/rdap/", // lowercased
		"httponly": "http://plain.example/",        // no HTTPS available: first URL
		"co.uk":    "https://two-labels.example/",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestParseBootstrapValid accepts a well-formed file of each category.
func TestParseBootstrapValid(t *testing.T) {
	for _, tt := range []struct{ category, body, key string }{
		{"ipv4", `{"services":[[["1.0.0.0/8","2.0.0.0/8"],["https://a.example/"]]]}`, "2.0.0.0/8"},
		{"ipv6", `{"services":[[["2001:200::/23"],["https://a.example/"]]]}`, "2001:200::/23"},
		{"asn", `{"services":[[["1-10","2043","11-20"],["https://a.example/"]]]}`, "2043"},
		{"dns", `{"services":[[["xn--fiqs8s"],["https://a.example/"]],[["com"],["https://a.example/"]]]}`, "xn--fiqs8s"},
	} {
		got, err := parseBootstrap(tt.category, []byte(tt.body))
		if err != nil || got[tt.key] != "https://a.example/" {
			t.Errorf("%s: got %v, %v; want %s present", tt.category, got, err, tt.key)
		}
	}
}

// TestParseBootstrapRejects covers every way a file is refused whole. A
// fetched category replaces the active one, so accepting the rest of a bad
// file would drop the bad entries from the index.
func TestParseBootstrapRejects(t *testing.T) {
	svc := func(ids, urls string) string { return `{"services":[[` + ids + `,` + urls + `]]}` }
	ok := `["https://a.example/"]`
	for _, tt := range []struct{ name, category, body string }{
		{"empty object", "dns", `{}`},
		{"null services", "dns", `{"services":null}`},
		{"no services", "dns", `{"services":[]}`},
		{"one member", "dns", `{"services":[[["com"]]]}`},
		{"three members", "dns", `{"services":[[["com"],["https://a.example/"],[]]]}`},
		{"numeric identifiers", "dns", svc(`[123]`, ok)},
		{"no identifiers", "dns", svc(`[]`, ok)},
		{"URLs not an array", "dns", svc(`["com"]`, `"https://a.example/"`)},
		{"no URLs", "dns", svc(`["com"]`, `[]`)},
		{"relative URL", "dns", svc(`["com"]`, `["/rdap/"]`)},
		{"ftp URL", "dns", svc(`["com"]`, `["ftp://a.example/"]`)},
		{"no trailing slash", "dns", svc(`["com"]`, `["https://a.example/rdap"]`)},
		{"query in URL", "dns", svc(`["com"]`, `["https://a.example/?x=1"]`)},
		{"userinfo in URL", "dns", svc(`["com"]`, `["https://u:p@a.example/"]`)},
		{"one bad URL among good", "dns", svc(`["com"]`, `["https://a.example/","bogus"]`)},
		{"empty domain", "dns", svc(`[""]`, ok)},
		{"underscore", "dns", svc(`["a_b"]`, ok)},
		{"leading hyphen", "dns", svc(`["-com"]`, ok)},
		{"empty label", "dns", svc(`["co..uk"]`, ok)},
		{"numeric TLD", "dns", svc(`["123"]`, ok)},
		{"64-byte label", "dns", svc(`["`+strings.Repeat("a", 64)+`"]`, ok)},
		{"conflicting servers", "dns", `{"services":[[["com"],["https://a.example/"]],[["com"],["https://b.example/"]]]}`},
		{"IPv6 in ipv4", "ipv4", svc(`["2001:db8::/32"]`, ok)},
		{"IPv4 in ipv6", "ipv6", svc(`["1.0.0.0/8"]`, ok)},
		{"mapped IPv4 in ipv6", "ipv6", svc(`["::ffff:1.0.0.0/104"]`, ok)},
		{"host bits set", "ipv4", svc(`["1.0.0.1/8"]`, ok)},
		{"zone", "ipv6", svc(`["fe80::%eth0/64"]`, ok)},
		{"not a prefix", "ipv4", svc(`["1.0.0.0"]`, ok)},
		{"reversed ASN range", "asn", svc(`["20-10"]`, ok)},
		{"ASN out of range", "asn", svc(`["1-4294967296"]`, ok)},
		{"ASN not a number", "asn", svc(`["as1"]`, ok)},
		{"overlapping ASN ranges", "asn", `{"services":[[["1-10"],["https://a.example/"]],[["10-20"],["https://b.example/"]]]}`},
		{"ASN inside a range", "asn", svc(`["1-10","5"]`, ok)},
		{"unknown category", "tld", svc(`["com"]`, ok)},
	} {
		if got, err := parseBootstrap(tt.category, []byte(tt.body)); err == nil {
			t.Errorf("%s: accepted, got %v", tt.name, got)
		}
	}
}

func TestFetchBootstrapErrors(t *testing.T) {
	newServer := func(handler http.HandlerFunc) *httptest.Server {
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("non-200 status", func(t *testing.T) {
		srv := newServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		if _, err := fetchBootstrap(context.Background(), srv.Client(), "dns", srv.URL); err == nil || !strings.Contains(err.Error(), "unexpected status") {
			t.Errorf("err = %v, want unexpected status", err)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		srv := newServer(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("{not json"))
		})
		if _, err := fetchBootstrap(context.Background(), srv.Client(), "dns", srv.URL); err == nil {
			t.Error("want JSON decode error")
		}
	})

	t.Run("oversized response", func(t *testing.T) {
		srv := newServer(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(make([]byte, maxBootstrapResponseSize+1))
		})
		if _, err := fetchBootstrap(context.Background(), srv.Client(), "dns", srv.URL); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("err = %v, want size limit error", err)
		}
	})

	t.Run("invalid URL", func(t *testing.T) {
		if _, err := fetchBootstrap(context.Background(), http.DefaultClient, "dns", "://bad"); err == nil {
			t.Error("want request creation error")
		}
	})

	t.Run("unreachable server", func(t *testing.T) {
		srv := newServer(func(w http.ResponseWriter, r *http.Request) {})
		url := srv.URL
		srv.Close()
		if _, err := fetchBootstrap(context.Background(), http.DefaultClient, "dns", url); err == nil {
			t.Error("want connection error")
		}
	})
}

// swapBootstrapURLs points every IANA category at test URLs and restores the
// real ones on cleanup.
func swapBootstrapURLs(t *testing.T, urls map[string]string) {
	t.Helper()
	old := ianaBootstrapURLs
	ianaBootstrapURLs = urls
	t.Cleanup(func() { ianaBootstrapURLs = old })
}

func TestFetchIANAPartialFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns":
			_, _ = w.Write([]byte(`{"services":[[["example"],["https://ok.example/rdap/"]]]}`))
		case "/ipv4":
			_, _ = w.Write([]byte(`{"services":[[["192.0.2.0/24"],["https://ok.example/rdap/"]]]}`))
		case "/ipv6":
			_, _ = w.Write([]byte(`{}`)) // parses, but is no bootstrap file
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	swapBootstrapURLs(t, map[string]string{
		"dns":  srv.URL + "/dns",
		"ipv4": srv.URL + "/ipv4",
		"ipv6": srv.URL + "/ipv6",
		"asn":  srv.URL + "/broken",
	})

	perCategory, failed := FetchIANA(context.Background(), srv.Client())

	for category, key := range map[string]string{"dns": "example", "ipv4": "192.0.2.0/24"} {
		if data, ok := perCategory[category]; !ok || data[key] != "https://ok.example/rdap/" {
			t.Errorf("category %s = %v, want fetched data", category, data)
		}
	}
	sort.Strings(failed)
	if len(failed) != 2 || failed[0] != "asn" || failed[1] != "ipv6" {
		t.Errorf("failed = %v, want [asn ipv6]", failed)
	}
	if len(perCategory) != 2 {
		t.Errorf("perCategory has %d categories, want 2", len(perCategory))
	}
}

func TestStartBootstrapRefreshDisabled(t *testing.T) {
	// interval <= 0 must be a no-op: no goroutine, no fetch.
	swapBootstrapURLs(t, map[string]string{"dns": "http://must-not-be-called.invalid/"})
	StartBootstrapRefresh(context.Background(), http.DefaultClient, 0)
}

func TestStartBootstrapRefreshUpdatesIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			// One permanently failing category exercises the partial-update path.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"services":[[["zzrefresh"],["https://refresh.example/rdap/"]]]}`))
	}))

	swapBootstrapURLs(t, map[string]string{
		"dns": srv.URL + "/ok",
		"asn": srv.URL + "/broken",
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		// Let an in-flight refresh finish before URLs are restored and the
		// index is reset.
		time.Sleep(50 * time.Millisecond)
		srv.Close()
		setActive(nil)
	})

	StartBootstrapRefresh(ctx, srv.Client(), 25*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for {
		if url, ok := LookupRdapServer("zzrefresh"); ok {
			if url != "https://refresh.example/rdap/" {
				t.Fatalf("zzrefresh = %q, want refreshed URL", url)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("bootstrap refresh never updated the index")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFetchBootstrapUserAgent verifies the configured User-Agent is sent,
// and that leaving it unset keeps Go's default rather than sending none.
func TestFetchBootstrapUserAgent(t *testing.T) {
	seen := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(`{"services":[[["com"],["https://a.example/"]]]}`))
	}))
	defer srv.Close()

	defer func(old func() string) { UserAgent = old }(UserAgent)
	for _, tt := range []struct{ set, wantPrefix string }{
		{"whois/test (+https://example.test)", "whois/test"},
		{"", "Go-http-client/"},
	} {
		UserAgent = nil
		if tt.set != "" {
			UserAgent = func() string { return tt.set }
		}
		if _, err := fetchBootstrap(context.Background(), srv.Client(), "dns", srv.URL); err != nil {
			t.Fatalf("fetchBootstrap: %v", err)
		}
		if got := <-seen; !strings.HasPrefix(got, tt.wantPrefix) {
			t.Errorf("UserAgent=%q: server saw %q, want prefix %q", tt.set, got, tt.wantPrefix)
		}
	}
}
