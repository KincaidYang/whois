package main

import (
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/serverlist"
)

// withMockWhoisServer starts a loopback WHOIS server answering every
// connection with the given response, and maps the given TLDs to it in
// serverlist.TLDToWhoisServer (restored on cleanup). It returns the number
// of queries the server has received so far.
func withMockWhoisServer(t *testing.T, response string, tlds ...string) *atomic.Int64 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock WHOIS server: %v", err)
	}
	var queries atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			queries.Add(1)
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte(response))
			}(conn)
		}
	}()

	t.Cleanup(func() { _ = listener.Close() })
	withWhoisServer(t, listener.Addr().String(), tlds...)
	return &queries
}

// withWhoisServer points the given TLDs at addr in serverlist.TLDToWhoisServer
// (restored on cleanup).
func withWhoisServer(t *testing.T, addr string, tlds ...string) {
	t.Helper()
	orig := serverlist.TLDToWhoisServer
	replaced := make(map[string]string, len(orig)+len(tlds))
	maps.Copy(replaced, orig)
	for _, tld := range tlds {
		replaced[tld] = addr
	}
	serverlist.TLDToWhoisServer = replaced
	t.Cleanup(func() { serverlist.TLDToWhoisServer = orig })
}

// TestWhoisDomainWithParser drives the WHOIS query path for a TLD that has a
// registered parser (.cn — WHOIS server, no RDAP), asserting the response is
// parsed into the regular JSON shape.
func TestWhoisDomainWithParser(t *testing.T) {
	withMockWhoisServer(t, `Domain Name: whoisparsertest.cn
ROID: 20030312s10001s00082127-cn
Domain Status: ok
Sponsoring Registrar: MockRegistrar
Name Server: ns1.example.cn
Name Server: ns2.example.cn
Registration Time: 2003-03-17 12:20:05
Expiration Time: 2027-03-17 12:20:05
DNSSEC: unsigned
`, "cn")

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/whoisparsertest.cn", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type: got %q", ct)
	}
	body := w.Body.String()
	if !strings.Contains(body, `"registrar":"MockRegistrar"`) {
		t.Errorf("parsed registrar missing: %s", body)
	}
	if !strings.Contains(body, "ns1.example.cn") {
		t.Errorf("parsed nameservers missing: %s", body)
	}
	if strings.Contains(body, `"unparsed":true`) {
		t.Errorf("response should be parsed, not raw-wrapped: %s", body)
	}

	// Second request must come from cache.
	w = httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/whoisparsertest.cn", nil))
	if got := w.Header().Get("X-Cache"); got != "HIT" {
		t.Errorf("X-Cache: got %q, want HIT", got)
	}
}

// TestWhoisDomainWithoutParser verifies a TLD with a WHOIS server but no
// parser gets the raw text wrapped in the stable JSON shape (unparsed=true).
func TestWhoisDomainWithoutParser(t *testing.T) {
	withMockWhoisServer(t, "Domain Name: test.zzwhoisonly\nSome unstructured registry text\n", "zzwhoisonly")

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/test.zzwhoisonly", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type: got %q", ct)
	}
	body := w.Body.String()
	if !strings.Contains(body, `"unparsed":true`) {
		t.Errorf("expected unparsed marker: %s", body)
	}
	if !strings.Contains(body, "Some unstructured registry text") {
		t.Errorf("raw text missing from rawText field: %s", body)
	}
}

// TestWhoisDomainRaw verifies ?raw=1 returns the bare WHOIS text as
// text/plain and serves the follow-up request from the raw: cache namespace.
func TestWhoisDomainRaw(t *testing.T) {
	const rawResponse = "Domain Name: rawtest.zzwhoisonly\nRaw registry answer\n"
	withMockWhoisServer(t, rawResponse, "zzwhoisonly")

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/rawtest.zzwhoisonly?raw=1", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type: got %q", ct)
	}
	if w.Body.String() != rawResponse {
		t.Errorf("raw body: %q", w.Body.String())
	}

	w = httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/rawtest.zzwhoisonly?raw=1", nil))
	if got := w.Header().Get("X-Cache"); got != "HIT" {
		t.Errorf("X-Cache: got %q, want HIT", got)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("cached raw Content-Type: got %q", ct)
	}
}

// TestWhoisDomainRawNoServer verifies ?raw=1 for a TLD without a WHOIS
// server is rejected with 404 (RDAP has no raw-text form to fall back to).
func TestWhoisDomainRawNoServer(t *testing.T) {
	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/example.zzqqxxnotld?raw=1", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "No WHOIS server known") {
		t.Errorf("body: %s", w.Body.String())
	}
}

// TestWhoisDomainNotFound verifies a registry "no matching record" answer for
// a parser TLD maps to a 404 problem response.
func TestWhoisDomainNotFound(t *testing.T) {
	withMockWhoisServer(t, "No matching record.\n", "cn")

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/whoisnotfound.cn", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// maxAge returns the max-age of a response's Cache-Control header.
func maxAge(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	cc := w.Header().Get("Cache-Control")
	_, v, ok := strings.Cut(cc, "max-age=")
	if !ok {
		t.Fatalf("no max-age in Cache-Control %q", cc)
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("bad max-age in Cache-Control %q: %v", cc, err)
	}
	return n
}

// TestWhoisUnverifiedReplyCachedBriefly verifies that a WHOIS reply which
// does not mention the queried domain — here a rate-limit notice from a TLD
// without a parser — is still returned, but cached only for the negative
// TTL instead of the full one, on both the JSON and the ?raw path.
func TestWhoisUnverifiedReplyCachedBriefly(t *testing.T) {
	queries := withMockWhoisServer(t, "Query rate limit exceeded. Try again later.\n", "zzwhoisonly")
	short := int(config.NegativeCacheExpiration.Seconds())
	if short <= 0 || short >= int(config.CacheExpiration.Seconds()) {
		t.Fatalf("test needs 0 < negative TTL (%d) < cache TTL (%v)", short, config.CacheExpiration)
	}

	for _, path := range []string{"/domain/ratelimited.zzwhoisonly", "/domain/ratelimited.zzwhoisonly?raw=1"} {
		w := httptest.NewRecorder()
		newTestMux().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d: %s", path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "Query rate limit exceeded") {
			t.Errorf("%s: reply text missing: %s", path, w.Body.String())
		}
		if got := maxAge(t, w); got != short {
			t.Errorf("%s: max-age = %d, want the negative TTL %d", path, got, short)
		}

		w = httptest.NewRecorder()
		newTestMux().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if got := w.Header().Get("X-Cache"); got != "HIT" {
			t.Errorf("%s: second request X-Cache = %q, want HIT (briefly cached)", path, got)
		}
		if got := maxAge(t, w); got > short {
			t.Errorf("%s: cached max-age = %d, want at most %d", path, got, short)
		}
	}
	if got := queries.Load(); got != 2 {
		t.Errorf("upstream queries = %d, want 2 (one per path, then cache hits)", got)
	}
}

// TestWhoisUnverifiedReplyNotCachedWithoutNegativeCaching verifies that with
// negative caching disabled, an unverified reply is not cached at all.
func TestWhoisUnverifiedReplyNotCachedWithoutNegativeCaching(t *testing.T) {
	queries := withMockWhoisServer(t, "Service temporarily unavailable\n", "zzwhoisonly")
	orig := config.NegativeCacheExpiration
	config.NegativeCacheExpiration = -1
	t.Cleanup(func() { config.NegativeCacheExpiration = orig })

	for i := range 2 {
		w := httptest.NewRecorder()
		newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/nocache.zzwhoisonly", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d: %s", i, w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-Cache"); got != "MISS" {
			t.Errorf("request %d: X-Cache = %q, want MISS", i, got)
		}
		if got := maxAge(t, w); got != 0 {
			t.Errorf("request %d: max-age = %d, want 0", i, got)
		}
	}
	if got := queries.Load(); got != 2 {
		t.Errorf("upstream queries = %d, want 2 (nothing cached)", got)
	}
}

// TestWhoisVerifiedReplyFullTTL verifies that an unparsed reply naming the
// queried domain keeps the regular cache TTL.
func TestWhoisVerifiedReplyFullTTL(t *testing.T) {
	withMockWhoisServer(t, "Domain Name: VERIFIED.ZZWHOISONLY\nRegistrar: Example\n", "zzwhoisonly")

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/verified.zzwhoisonly", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got, want := maxAge(t, w), int(config.CacheExpiration.Seconds()); got != want {
		t.Errorf("max-age = %d, want the full TTL %d", got, want)
	}
}

// TestWhoisUnverifiedReplyNeverOutlivesRegularTTL verifies that with a
// regular cache TTL shorter than the negative one, an unverified reply is
// kept for the regular TTL, never longer than a verified reply would be.
func TestWhoisUnverifiedReplyNeverOutlivesRegularTTL(t *testing.T) {
	withMockWhoisServer(t, "Service temporarily unavailable\n", "zzwhoisonly")
	origPos, origNeg := config.CacheExpiration, config.NegativeCacheExpiration
	config.CacheExpiration, config.NegativeCacheExpiration = 30*time.Second, time.Minute
	t.Cleanup(func() { config.CacheExpiration, config.NegativeCacheExpiration = origPos, origNeg })

	w := httptest.NewRecorder()
	newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/domain/shortttl.zzwhoisonly", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := maxAge(t, w); got != 30 {
		t.Errorf("max-age = %d, want 30 (the regular TTL, which is shorter)", got)
	}
}
