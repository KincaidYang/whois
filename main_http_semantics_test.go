package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
)

// TestKeyedResponsesNotStoredByDefault verifies that with authentication on,
// every response behind a key defaults to "private, no-store" (a shared
// cache must not hand it to another caller), and only results meant to be
// cached replace that with a private max-age.
func TestKeyedResponsesNotStoredByDefault(t *testing.T) {
	withTestAuthClients(t, []config.AuthClient{{Key: "cc-key", Name: "cc"}})
	const domain = "cachecontrolkeyed.cn"
	if err := config.CacheManager.Set(context.Background(), handlers.CacheKeyPrefix+domain, `{"ldhName":"`+domain+`"}`, time.Minute); err != nil {
		t.Fatal(err)
	}

	get := func(path, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		return authRequest(req)
	}
	for _, tc := range []struct {
		name, path, key string
		wantCode        int
	}{
		{"info", "/info", "cc-key", http.StatusOK},
		{"unauthenticated", "/info", "", http.StatusUnauthorized},
		{"bad request", "/domain/not_a_domain", "cc-key", http.StatusBadRequest},
	} {
		w := get(tc.path, tc.key)
		if w.Code != tc.wantCode {
			t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.wantCode)
		}
		if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Errorf("%s: Cache-Control = %q, want %q", tc.name, got, "private, no-store")
		}
	}

	w := get("/"+domain, "cc-key")
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Cache-Control"), "private, max-age=") {
		t.Errorf("cached result: %d, Cache-Control %q, want 200 with a private max-age", w.Code, w.Header().Get("Cache-Control"))
	}

	// The probes stay outside authentication and its default.
	if got := get("/health", "").Header().Get("Cache-Control"); got == "private, no-store" {
		t.Errorf("/health got the keyed default %q", got)
	}
}

// TestReadEndpointsRejectOtherMethods verifies the query and read-only
// endpoints answer methods other than GET and HEAD with 405 and Allow
// instead of running, and that HEAD gets GET's ETag and revalidation.
func TestReadEndpointsRejectOtherMethods(t *testing.T) {
	withTestAuthKeys(t) // open instance
	for _, tc := range []struct{ method, path string }{
		{"DELETE", "/example.com"},
		{"PUT", "/domain/example.com"},
		{"POST", "/ip/192.0.2.1"},
		{"DELETE", "/autnum/13335"},
		{"POST", "/info"},
		{"DELETE", "/openapi.json"},
		{"POST", "/health"},
	} {
		w := authRequest(httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s %s: %d, Allow %q; want 405 with Allow: GET, HEAD", tc.method, tc.path, w.Code, w.Header().Get("Allow"))
		}
	}

	// CORS preflight is still answered.
	pre := httptest.NewRequest("OPTIONS", "/example.com", nil)
	pre.Header.Set("Origin", "https://example.org")
	pre.Header.Set("Access-Control-Request-Method", "GET")
	if w := authRequest(pre); w.Code >= 400 {
		t.Errorf("OPTIONS preflight: %d, want it answered", w.Code)
	}

	const domain = "headetag.cn"
	if err := config.CacheManager.Set(context.Background(), handlers.CacheKeyPrefix+domain, `{"ldhName":"`+domain+`"}`, time.Minute); err != nil {
		t.Fatal(err)
	}
	getETag := authRequest(httptest.NewRequest("GET", "/"+domain, nil)).Header().Get("ETag")
	head := authRequest(httptest.NewRequest("HEAD", "/"+domain, nil))
	if head.Code != http.StatusOK || head.Header().Get("ETag") == "" || head.Header().Get("ETag") != getETag {
		t.Errorf("HEAD: %d, ETag %q; want 200 with GET's ETag %q", head.Code, head.Header().Get("ETag"), getETag)
	}
	cond := httptest.NewRequest("HEAD", "/"+domain, nil)
	cond.Header.Set("If-None-Match", getETag)
	if w := authRequest(cond); w.Code != http.StatusNotModified {
		t.Errorf("HEAD with a matching If-None-Match: %d, want 304", w.Code)
	}
}
