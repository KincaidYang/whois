package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
	"golang.org/x/net/idna"
)

// TestHandlerPSLPrivateSuffixQueriesRegistrableDomain verifies that a name
// under a Public Suffix List *private*-section entry (blogspot.com is not a
// registry, just a hosting platform PSL treats as if it were a TLD) is
// resolved to the actual object registered with the real ICANN registry
// (blogspot.com under .com), not queried as if the subdomain itself were
// registrable — which no registry has ever heard of.
func TestHandlerPSLPrivateSuffixQueriesRegistrableDomain(t *testing.T) {
	var gotPath atomic.Value
	withFakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"blogspot.com"}`))
	}, "com")

	req := httptest.NewRequest("GET", "/test.blogspot.com", nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got, _ := gotPath.Load().(string); got != "/domain/blogspot.com" {
		t.Errorf("upstream path: got %q, want /domain/blogspot.com (the registered object, not the private-suffix subdomain)", got)
	}
	if !strings.Contains(w.Body.String(), `"ldhName":"blogspot.com"`) {
		t.Errorf("response body missing ldhName for the registrable domain: %s", w.Body.String())
	}
}

// TestHandlerUnknownTLD exercises HandleDomain's server-selection logic for a
// syntactically valid domain whose TLD has neither an RDAP nor a WHOIS server.
// Having no server for the TLD is an answer about the requested resource, not
// a server-side failure, so it is a 404. This path is network-free.
func TestHandlerUnknownTLD(t *testing.T) {
	req := httptest.NewRequest("GET", "/example.zzqqxxnotld", nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "#not-found") {
		t.Errorf("body missing not-found problem type: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "No WHOIS or RDAP server known") {
		t.Errorf("unexpected body: %s", w.Body.String())
	}
}

// TestHandlerTextPlainCacheHit verifies that a cached ?raw answer is served
// as text/plain like the live one, even when the WHOIS text happens to start
// with "{": the type used to be guessed from the first byte of the body.
func TestHandlerTextPlainCacheHit(t *testing.T) {
	domain := "textplaintest99999.cn"
	key := handlers.CacheKeyPrefix + "raw:" + domain
	cached := "{ registry banner }\nDomain Name: textplaintest99999.cn\nRaw WHOIS text, not JSON\n"
	ctx := context.Background()
	if err := config.CacheManager.Set(ctx, key, cached, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	req := httptest.NewRequest("GET", "/"+domain+"?raw=1", nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("expected text/plain content type, got %q", ct)
	}
	if !strings.Contains(w.Body.String(), "Raw WHOIS text") {
		t.Errorf("response body missing cached content: %s", w.Body.String())
	}
}

// TestHandlerIDNCacheHit confirms a Unicode IDN request is accepted at the entry
// point and resolved against the punycode cache key written by HandleDomain.
func TestHandlerIDNCacheHit(t *testing.T) {
	unicode := "例子idntest.cn"
	punycode, err := idna.ToASCII(unicode)
	if err != nil {
		t.Fatalf("idna.ToASCII: %v", err)
	}
	key := handlers.CacheKeyPrefix + punycode
	cached := `{"ldhName":"` + punycode + `"}`
	ctx := context.Background()
	if err := config.CacheManager.Set(ctx, key, cached, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	req := httptest.NewRequest("GET", "/"+unicode, nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for IDN input, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), punycode) {
		t.Errorf("response body missing punycode domain: %s", w.Body.String())
	}
}

// TestHandlerNegativeCacheHit verifies a cached negative marker is served as a
// 404 rather than as a normal payload, exercising the read-side interception.
func TestHandlerNegativeCacheHit(t *testing.T) {
	domain := "negativecachetest99999.cn"
	key := handlers.CacheKeyPrefix + domain
	ctx := context.Background()
	// Seed a not-found negative marker (same encoding CacheNegativeResult writes).
	if err := config.CacheManager.Set(ctx, key, "\x00neg:notfound", time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	req := httptest.NewRequest("GET", "/"+domain, nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for negative cache hit, got %d", w.Code)
	}
}

// TestHandlerIPCacheHit confirms the IP branch resolves and serves cached data.
func TestHandlerIPCacheHit(t *testing.T) {
	ip := "192.0.2.1"
	key := handlers.CacheKeyPrefix + ip
	cached := `{"objectClassName":"ip network","handle":"192.0.2.0/24"}`
	ctx := context.Background()
	if err := config.CacheManager.Set(ctx, key, cached, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	req := httptest.NewRequest("GET", "/"+ip, nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "192.0.2.0/24") {
		t.Errorf("response body missing cached IP data: %s", w.Body.String())
	}
}
