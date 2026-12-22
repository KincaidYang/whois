package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
	"github.com/KincaidYang/whois/internal/netguard"
)

// TestMain loads the configuration once for the whole package, mirroring the
// explicit config.Load() call in main(). Upstream stand-ins run on loopback,
// which netguard refuses outside tests.
//
// Redis is disabled whatever config.yaml says: the repository's config points
// at 127.0.0.1:6379, and on a machine running Redis there the tests would
// write their stand-in results into the real whois:v1: cache.
func TestMain(m *testing.M) {
	if err := os.Setenv("WHOIS_REDIS_ADDR", ""); err != nil {
		panic(err)
	}
	config.Load()
	netguard.SetAllowPrivateForTesting(true)
	os.Exit(m.Run())
}

func TestHandlerBadRequest(t *testing.T) {
	req := httptest.NewRequest("GET", "/not_a_valid_input!!", nil)
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestHandlerRateLimit(t *testing.T) {
	cap := cap(config.ConcurrencyLimiter)
	for range cap {
		config.ConcurrencyLimiter <- struct{}{}
	}
	defer func() {
		for range cap {
			<-config.ConcurrencyLimiter
		}
	}()

	req := httptest.NewRequest("GET", "/example.com", nil)
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429, got %d", w.Code)
	}

	// A cached answer needs no slot.
	const cached = "cachedwhenfull99999.cn"
	key := handlers.CacheKeyPrefix + cached
	if err := config.CacheManager.Set(context.Background(), key, `{"ldhName":"cachedwhenfull99999.cn"}`, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}
	w = httptest.NewRecorder()
	handler(w, httptest.NewRequest("GET", "/"+cached, nil))
	if w.Code != http.StatusOK || w.Header().Get("X-Cache") != "HIT" {
		t.Errorf("cached query: got %d, X-Cache %q; want 200, HIT", w.Code, w.Header().Get("X-Cache"))
	}
}

func TestHandlerCacheHit(t *testing.T) {
	domain := "cachehittest99999.cn"
	key := handlers.CacheKeyPrefix + domain
	cached := `{"objectClassName":"domain","ldhName":"cachehittest99999.cn","registrationDate":"2020-01-01T00:00:00Z"}`
	ctx := context.Background()
	if err := config.CacheManager.Set(ctx, key, cached, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	req := httptest.NewRequest("GET", "/"+domain, nil)
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "cachehittest99999.cn") {
		t.Errorf("response body missing cached domain: %s", w.Body.String())
	}
	if got := w.Header().Get("X-Cache"); got != "HIT" {
		t.Errorf("X-Cache: got %q, want HIT", got)
	}
	if cc := w.Header().Get("Cache-Control"); !strings.HasPrefix(cc, "public, max-age=") {
		t.Errorf("Cache-Control: got %q", cc)
	}
}

func TestHandleHealth(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()
	handlers.HandleHealth(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type: got %q", ct)
	}
}

func TestHandleReady(t *testing.T) {
	req := httptest.NewRequest("GET", "/ready", nil)
	w := httptest.NewRecorder()
	handlers.HandleReady(w, req)
	// 200 or 503 are both valid depending on Redis availability
	if w.Code != http.StatusOK && w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 200 or 503, got %d", w.Code)
	}
}

func TestHandleInfo(t *testing.T) {
	req := httptest.NewRequest("GET", "/info", nil)
	w := httptest.NewRecorder()
	handlers.HandleInfo(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "goVersion") {
		t.Errorf("response missing goVersion field: %s", body)
	}
}

// TestSuiteDoesNotUseRedis guards TestMain's isolation: the suite must run on
// the in-memory cache, never on a Redis server that happens to be reachable.
func TestSuiteDoesNotUseRedis(t *testing.T) {
	if config.RedisClient != nil {
		t.Fatal("the test suite is connected to Redis; TestMain must disable it")
	}
}
