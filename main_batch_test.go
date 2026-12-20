package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
)

// withTestBatch enables the batch endpoint for the duration of a test.
func withTestBatch(t *testing.T, enabled bool, maxItems int) {
	t.Helper()
	oldEnabled, oldMax := config.BatchEnabled, config.BatchMaxItems
	config.BatchEnabled, config.BatchMaxItems = enabled, maxItems
	t.Cleanup(func() { config.BatchEnabled, config.BatchMaxItems = oldEnabled, oldMax })
}

func postBatch(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/batch", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	batchHandler(w, req)
	return w
}

// TestBatchDisabled verifies the endpoint is off by default and answers with
// the batch-disabled problem.
func TestBatchDisabled(t *testing.T) {
	withTestBatch(t, false, 10)

	w := postBatch(t, `{"queries": ["example.com"]}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "#batch-disabled") {
		t.Errorf("body missing batch-disabled problem type: %s", w.Body.String())
	}
}

// TestBatchMethodNotAllowed verifies non-POST requests get a 405 with Allow.
func TestBatchMethodNotAllowed(t *testing.T) {
	withTestBatch(t, true, 10)

	req := httptest.NewRequest("GET", "/batch", nil)
	w := httptest.NewRecorder()
	batchHandler(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "POST" {
		t.Errorf("Allow: got %q, want POST", got)
	}
}

// TestBatchBadRequests verifies malformed bodies, empty lists and oversized
// batches are rejected with 400.
func TestBatchBadRequests(t *testing.T) {
	withTestBatch(t, true, 2)

	for name, body := range map[string]string{
		"not json":       `not json at all`,
		"unknown field":  `{"queris": ["example.com"]}`,
		"empty list":     `{"queries": []}`,
		"over maxItems":  `{"queries": ["a.com", "b.com", "c.com"]}`,
		"trailing value": `{"queries": ["a.com"]}{"queries": ["b.com"]}`,
		"trailing junk":  `{"queries": ["a.com"]} extra`,
	} {
		w := postBatch(t, body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", name, w.Code)
		}
	}
}

// TestBatchMixedResults verifies per-item successes and failures coexist in
// one 200 response: a cached domain answers from cache, an invalid input gets
// a per-item 400 problem, and an unknown TLD reports its per-item 404 — all
// network-free.
func TestBatchMixedResults(t *testing.T) {
	withTestBatch(t, true, 10)

	domain := "batchcachedtest.cn"
	key := handlers.CacheKeyPrefix + domain
	if err := config.CacheManager.Set(context.Background(), key, `{"ldhName":"`+domain+`"}`, time.Minute); err != nil {
		t.Fatalf("failed to seed cache: %v", err)
	}

	w := postBatch(t, `{"queries": ["`+domain+`", "!!not-valid!!", "nx.zzqqxxnotld"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp handlers.BatchResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(resp.Results))
	}

	cached := resp.Results[0]
	if cached.Query != domain || cached.Status != http.StatusOK || cached.Error != nil {
		t.Errorf("cached item: %+v", cached)
	}
	if !strings.Contains(string(cached.Data), domain) {
		t.Errorf("cached item data missing domain: %s", cached.Data)
	}

	invalid := resp.Results[1]
	if invalid.Status != http.StatusBadRequest || invalid.Data != nil {
		t.Errorf("invalid item: %+v", invalid)
	}
	if !strings.Contains(string(invalid.Error), "#bad-request") {
		t.Errorf("invalid item error missing problem type: %s", invalid.Error)
	}

	noServer := resp.Results[2]
	if noServer.Status != http.StatusNotFound || noServer.Data != nil {
		t.Errorf("no-server item: %+v", noServer)
	}
}

// TestBatchClassifiesIPAndASN verifies batch items are classified and
// canonicalized like single queries: an expanded IPv6 address, a prefix with
// host bits set and an "AS"-prefixed number all answer from the cache entry of
// their canonical form instead of missing it and going upstream.
func TestBatchClassifiesIPAndASN(t *testing.T) {
	withTestBatch(t, true, 10)

	seeded := map[string]string{
		"2001:db8:ffff::1": `{"objectClassName":"ip network","handle":"seeded-ip"}`,
		"203.0.113.0/24":   `{"objectClassName":"ip network","handle":"seeded-cidr"}`,
		"64500":            `{"objectClassName":"autnum","handle":"seeded-asn"}`,
	}
	for k, v := range seeded {
		if err := config.CacheManager.Set(context.Background(), handlers.CacheKeyPrefix+k, v, time.Minute); err != nil {
			t.Fatalf("failed to seed cache: %v", err)
		}
	}

	results := handlers.RunBatch(context.Background(), []string{"2001:0DB8:FFFF:0:0:0:0:1", "203.0.113.7/24", "AS64500"})
	for i, want := range []string{"seeded-ip", "seeded-cidr", "seeded-asn"} {
		item := results[i]
		if item.Status != http.StatusOK {
			t.Errorf("%s: expected 200, got %d (%s)", item.Query, item.Status, item.Error)
			continue
		}
		if !strings.Contains(string(item.Data), want) {
			t.Errorf("%s: expected the cached %s entry, got: %s", item.Query, want, item.Data)
		}
	}
}

// TestBatchExpiredDeadline verifies queries still queued when the batch
// deadline expires are reported as per-item errors instead of starting late —
// the singleflight layer would otherwise give them a fresh detached timeout
// that can outlive the HTTP response.
func TestBatchExpiredDeadline(t *testing.T) {
	withTestBatch(t, true, 10)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results := handlers.RunBatch(ctx, []string{"a.cn", "b.cn"})
	for _, item := range results {
		if item.Status != http.StatusInternalServerError {
			t.Errorf("%s: expected 500 for expired deadline, got %d", item.Query, item.Status)
		}
		if !strings.Contains(string(item.Error), "deadline expired") {
			t.Errorf("%s: expected deadline detail, got: %s", item.Query, item.Error)
		}
	}
}

// TestBatchChargesRateLimitTokens verifies a batch of N queries consumes N
// tokens of the key's budget: the middleware charges 1, the handler the
// remaining N-1, so the next request is rejected.
func TestBatchChargesRateLimitTokens(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("batch-key", "batcher", 3)})

	// Seed all three so the batch itself stays network-free.
	for _, d := range []string{"batchtokena.cn", "batchtokenb.cn", "batchtokenc.cn"} {
		if err := config.CacheManager.Set(context.Background(), handlers.CacheKeyPrefix+d, `{"ldhName":"`+d+`"}`, time.Minute); err != nil {
			t.Fatalf("failed to seed cache: %v", err)
		}
	}

	req := httptest.NewRequest("POST", "/batch", strings.NewReader(`{"queries": ["batchtokena.cn", "batchtokenb.cn", "batchtokenc.cn"]}`))
	req.Header.Set("X-API-Key", "batch-key")
	w := authRequest(req)
	if w.Code != http.StatusOK {
		t.Fatalf("batch within budget: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Budget (3/min) is now fully spent: a single follow-up request is 429.
	follow := httptest.NewRequest("GET", "/info", nil)
	follow.Header.Set("X-API-Key", "batch-key")
	if w := authRequest(follow); w.Code != http.StatusTooManyRequests {
		t.Errorf("after batch: expected 429, got %d", w.Code)
	}
}

// TestBatchOverBudget verifies a batch larger than the key's whole budget is
// rejected outright (no Retry-After could ever make it succeed).
func TestBatchOverBudget(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("tiny-key", "tiny", 2)})

	req := httptest.NewRequest("POST", "/batch", strings.NewReader(`{"queries": ["a.cn", "b.cn", "c.cn", "d.cn"]}`))
	req.Header.Set("X-API-Key", "tiny-key")
	w := authRequest(req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Reduce the batch size") {
		t.Errorf("expected the over-budget detail, got: %s", w.Body.String())
	}
}

// TestBatchAtBudgetPlusOne covers a batch one larger than the key's budget:
// its N-1 extra tokens fit the bucket, so it used to get a Retry-After, but
// with the token withAuth takes every retry falls one short again. It can
// never succeed and must say so.
func TestBatchAtBudgetPlusOne(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("two-key", "two", 2)})

	req := httptest.NewRequest("POST", "/batch", strings.NewReader(`{"queries": ["a.cn", "b.cn", "c.cn"]}`))
	req.Header.Set("X-API-Key", "two-key")
	w := authRequest(req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}
	if w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), "Reduce the batch size") {
		t.Errorf("expected the over-budget answer without Retry-After, got Retry-After %q: %s",
			w.Header().Get("Retry-After"), w.Body.String())
	}
}

// TestBatchShortBudgetRetryAfter covers a batch that fits the key's budget
// but not what is left of it: it is refused with a Retry-After long enough
// for the whole batch, the request's own token included.
func TestBatchShortBudgetRetryAfter(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("three-key", "three", 3)})

	// Spend one of three tokens.
	first := httptest.NewRequest("GET", "/info", nil)
	first.Header.Set("X-API-Key", "three-key")
	if w := authRequest(first); w.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d", w.Code)
	}

	// The batch takes one more on entry, leaving one for its 2 remaining
	// items. Its retry needs all three, two more than are left: 40s at 20s
	// per token.
	req := httptest.NewRequest("POST", "/batch", strings.NewReader(`{"queries": ["a.cn", "b.cn", "c.cn"]}`))
	req.Header.Set("X-API-Key", "three-key")
	w := authRequest(req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "40" {
		t.Errorf("Retry-After = %q, want \"40\"", got)
	}
}
