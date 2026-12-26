package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
	"github.com/prometheus/client_golang/prometheus"
)

// mcpBatchBody builds a JSON-RPC batch of n whois_lookup calls. The queries are
// invalid on purpose so the calls answer without any network access.
func mcpBatchBody(n int) string {
	msgs := make([]string, n)
	for i := range msgs {
		msgs[i] = `{"jsonrpc":"2.0","id":` + strconv.Itoa(i+1) +
			`,"method":"tools/call","params":{"name":"whois_lookup","arguments":{"query":"!!bad` + strconv.Itoa(i) + `"}}}`
	}
	return "[" + strings.Join(msgs, ",") + "]"
}

// mcpRequest posts body to /mcp with the given API key and no
// MCP-Protocol-Version header, which the go-sdk treats as 2025-03-26 — the
// last protocol version that allows JSON-RPC batches.
func mcpRequest(key, body string) *httptest.ResponseRecorder {
	return mcpRequestVersion(key, body, "")
}

// mcpRequestVersion is mcpRequest with an explicit MCP-Protocol-Version.
func mcpRequestVersion(key, body, version string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	if version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("X-API-Key", key)
	return authRequest(req)
}

func infoAllowed(t *testing.T, key string) bool {
	t.Helper()
	req := httptest.NewRequest("GET", "/info", nil)
	req.Header.Set("X-API-Key", key)
	return authRequest(req).Code == http.StatusOK
}

// TestDebugVarsNotServed verifies the server does not expose the expvar
// endpoint that client_golang's import of expvar registers on
// http.DefaultServeMux.
func TestDebugVarsNotServed(t *testing.T) {
	w := authRequest(httptest.NewRequest("GET", "/debug/vars", nil))
	if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "memstats") {
		t.Fatalf("/debug/vars is served: %d %s", w.Code, w.Body.String())
	}
}

// TestMCPBatchChargesPerToolCall verifies a JSON-RPC batch costs one token per
// tools/call, so it cannot run more lookups than the key's budget allows.
func TestMCPBatchChargesPerToolCall(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 3)})

	w := mcpRequest("mcp-key", mcpBatchBody(3))
	if w.Code != http.StatusOK {
		t.Fatalf("batch within budget: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if n := strings.Count(w.Body.String(), `"jsonrpc"`); n != 3 {
		t.Fatalf("expected 3 batch responses, got %d: %s", n, w.Body.String())
	}
	if infoAllowed(t, "mcp-key") {
		t.Error("after a 3-call batch on a 3/min key: expected 429, got through")
	}
}

// TestMCPBatchOverBudget verifies a batch larger than the key's whole budget
// is rejected without running and without spending the rest of the budget.
func TestMCPBatchOverBudget(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 2)})

	w := mcpRequest("mcp-key", mcpBatchBody(5))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over-budget batch: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Reduce the batch size") {
		t.Errorf("expected the batch-size detail, got: %s", w.Body.String())
	}
	// The request itself cost one token; the second is still there.
	if !infoAllowed(t, "mcp-key") {
		t.Error("over-budget batch spent more than the request's own token")
	}
}

// TestMCPBatchExhaustedBudget verifies a batch that fits the budget but not
// the tokens left answers 429 with Retry-After.
func TestMCPBatchExhaustedBudget(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 3)})

	if !infoAllowed(t, "mcp-key") {
		t.Fatal("first request rejected")
	}
	w := mcpRequest("mcp-key", mcpBatchBody(3))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d (Retry-After %q): %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
}

// TestMCPBatchNonCallsFree verifies only tools/call messages count: a batch
// of listings costs the one token of its HTTP request.
func TestMCPBatchNonCallsFree(t *testing.T) {
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 2)})

	body := `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/list"}]`
	if w := mcpRequest("mcp-key", body); w.Code != http.StatusOK {
		t.Fatalf("listing batch: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !infoAllowed(t, "mcp-key") {
		t.Error("a batch without tool calls spent more than one token")
	}
}

// TestMCPOversizedBodyWithLimitedKey verifies the body cap still answers 413
// when limitMCPBatch reads the body first.
func TestMCPOversizedBodyWithLimitedKey(t *testing.T) {
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 5)})

	w := mcpRequest("mcp-key", "["+strings.Repeat(" ", maxMCPBody)+"]")
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", w.Code, w.Body.String())
	}
}

// TestMCPBatchChargeFollowsProtocolVersion verifies batches are charged only
// when the SDK will run them: on 2025-03-26 (as with no header), but not on a
// version that forbids batching or one the SDK does not support, which it
// rejects whole.
func TestMCPBatchChargeFollowsProtocolVersion(t *testing.T) {
	withTestBatch(t, true, 10)
	cases := []struct {
		version  string
		wantCode int
		charged  bool
	}{
		{"2025-03-26", http.StatusOK, true},
		{"2025-06-18", http.StatusBadRequest, false},
		{"2026-07-28", http.StatusBadRequest, false},
		{"2024-01-01", http.StatusBadRequest, false},
	}
	for _, c := range cases {
		t.Run(c.version, func(t *testing.T) {
			withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 3)})
			if w := mcpRequestVersion("mcp-key", mcpBatchBody(3), c.version); w.Code != c.wantCode {
				t.Fatalf("expected %d, got %d: %s", c.wantCode, w.Code, w.Body.String())
			}
			// Charged: 3 tokens gone. Not charged: only the request's own.
			if got := infoAllowed(t, "mcp-key"); got == c.charged {
				t.Errorf("charged = %v, want %v", !got, c.charged)
			}
		})
	}
}

// TestMCPBatchRejectedBySDKNotCharged verifies a legacy-protocol batch the
// SDK rejects whole — here tools/call objects missing the JSON-RPC fields —
// costs only the request's own token.
func TestMCPBatchRejectedBySDKNotCharged(t *testing.T) {
	withTestBatch(t, true, 10)
	withTestAuthClients(t, []config.AuthClient{limitedClient("mcp-key", "mcp", 3)})

	body := `[{"method":"tools/call"},{"method":"tools/call"},{"method":"tools/call"}]`
	if w := mcpRequest("mcp-key", body); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed batch: expected 400, got %d: %s", w.Code, w.Body.String())
	}
	for i := range 2 {
		if !infoAllowed(t, "mcp-key") {
			t.Fatalf("follow-up request %d rejected: the rejected batch was charged", i+1)
		}
	}
}

func TestInspectMCPBatch(t *testing.T) {
	withTestBatch(t, true, 10)
	const batchCall = `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"whois_batch_lookup","arguments":{"queries":["a.com","b.com","c.com"]}}}`
	cases := []struct {
		body string
		want mcpBatch
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, mcpBatch{}},
		{"  \n\t" + mcpBatchBody(4), mcpBatch{4, 4, 4}},
		{`[{"jsonrpc":"2.0","id":1,"method":"tools/call"},{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`, mcpBatch{3, 1, 1}},
		{`[` + batchCall + `,{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`, mcpBatch{2, 2, 4}},
		// A notification is not a call, even with method tools/call.
		{`[{"jsonrpc":"2.0","method":"tools/call"},{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`, mcpBatch{2, 1, 1}},
		// One undecodable message makes the SDK reject the whole batch.
		{`[{"jsonrpc":"2.0","id":1,"method":"tools/call"},{"method":"tools/call"}]`, mcpBatch{}},
		{`[{"jsonrpc":"2.0","id":1,"method":"tools/call"},42]`, mcpBatch{}},
		{`[]`, mcpBatch{}},
		{``, mcpBatch{}},
	}
	for _, c := range cases {
		if got, err := inspectMCPBatch([]byte(c.body)); err != nil || got != c.want {
			t.Errorf("inspectMCPBatch(%q) = %+v, %v, want %+v", c.body, got, err, c.want)
		}
	}
	for _, body := range []string{`[{"method":"tools/call"},`, mcpBatchBody(2) + "x"} {
		if _, err := inspectMCPBatch([]byte(body)); err == nil {
			t.Errorf("inspectMCPBatch(%q): expected an error", body)
		}
	}
}

// TestMCPBatchLimits verifies a JSON-RPC batch is held to batch.enabled and
// batch.maxItems with no API key involved, and that one the limits can't be
// checked on does not run.
func TestMCPBatchLimits(t *testing.T) {
	listing := func(n int) string {
		return "[" + strings.TrimSuffix(strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"ping"},`, n), ",") + "]"
	}
	bulk := func(queries int) string {
		return `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whois_batch_lookup","arguments":{"queries":[` +
			strings.TrimSuffix(strings.Repeat(`"!!bad",`, queries), ",") + `]}}},` + strings.TrimPrefix(mcpBatchBody(1), "[")
	}
	cases := []struct {
		name    string
		enabled bool
		body    string
		want    int
		detail  string
	}{
		{"one call, batches off", false, mcpBatchBody(1), http.StatusOK, ""},
		{"two calls, batches off", false, mcpBatchBody(2), http.StatusForbidden, "batch-disabled"},
		{"at the limit", true, mcpBatchBody(3), http.StatusOK, ""},
		{"over the limit", true, mcpBatchBody(4), http.StatusBadRequest, "is 3."},
		{"over the limit without calls", false, listing(4), http.StatusBadRequest, "is 3."},
		{"nested batch at the limit", true, bulk(2), http.StatusOK, ""},
		{"nested batch over the limit", true, bulk(3), http.StatusBadRequest, "is 3."},
		{"trailing data", true, mcpBatchBody(2) + "x", http.StatusBadRequest, "Invalid JSON-RPC batch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withTestBatch(t, c.enabled, 3)
			w := mcpRequest("", c.body)
			if w.Code != c.want || !strings.Contains(w.Body.String(), c.detail) {
				t.Errorf("got %d %s, want %d with %q", w.Code, w.Body.String(), c.want, c.detail)
			}
		})
	}
}

// blockingWriter holds up the response until released, like a client that
// stops reading.
type blockingWriter struct {
	*httptest.ResponseRecorder
	writing, release chan struct{}
	once             sync.Once
}

func (w *blockingWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { close(w.writing) })
	<-w.release
	return w.ResponseRecorder.Write(b)
}

// TestMCPHoldsSlotWhileWriting verifies an /mcp exchange occupies one
// concurrency slot until its response is out, whatever it asks for.
func TestMCPHoldsSlotWhileWriting(t *testing.T) {
	h := newTestMux()
	w := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), release: make(chan struct{})}
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	done := make(chan struct{})
	go func() { defer close(done); h.ServeHTTP(w, req) }()

	<-w.writing
	if n := len(config.ConcurrencyLimiter); n != 1 {
		t.Errorf("slots taken while writing = %d, want 1", n)
	}
	close(w.release)
	<-done
	if n := len(config.ConcurrencyLimiter); n != 0 {
		t.Errorf("slots taken afterwards = %d, want 0", n)
	}
}

// TestCacheOnlyPlacesAreBounded verifies that with every concurrency slot
// taken, cached answers go on only while there is a place for them.
func TestCacheOnlyPlacesAreBounded(t *testing.T) {
	fill := func(ch chan struct{}) (drain func()) {
		n := cap(ch)
		for range n {
			ch <- struct{}{}
		}
		return func() {
			for range n {
				<-ch
			}
		}
	}
	key := handlers.CacheKeyPrefix + "cached-only.com"
	if err := config.CacheManager.Set(t.Context(), key, `{"ldhName":"cached-only.com"}`, time.Minute); err != nil {
		t.Fatal(err)
	}
	get := func() int {
		w := httptest.NewRecorder()
		newTestMux().ServeHTTP(w, httptest.NewRequest("GET", "/cached-only.com", nil))
		return w.Code
	}
	list := func() int { return mcpRequest("", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`).Code }

	defer fill(config.ConcurrencyLimiter)()
	if g, l := get(), list(); g != http.StatusOK || l != http.StatusOK {
		t.Errorf("places free: got %d and %d, want 200", g, l)
	}
	drain := fill(config.CacheOnlyLimiter)
	if g, l := get(), list(); g != http.StatusTooManyRequests || l != http.StatusTooManyRequests {
		t.Errorf("no place free: got %d and %d, want 429", g, l)
	}
	drain()
	if g := get(); g != http.StatusOK {
		t.Errorf("places free again: got %d, want 200", g)
	}
}

// TestMetricsRequestsBounded verifies /metrics refuses requests past
// maxMetricsRequests instead of gathering for all of them.
func TestMetricsRequestsBounded(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "blocking"}, func() float64 {
		started <- struct{}{}
		<-release
		return 0
	}))
	h := metricsHandler(reg)
	var wg sync.WaitGroup
	for range maxMetricsRequests {
		wg.Go(func() { h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/metrics", nil)) })
		<-started
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("got %d, want 503", w.Code)
	}
	close(release)
	wg.Wait()
}

// TestNewServerUsesOwnMux verifies the production server serves the routes
// built by newServerHandler, not http.DefaultServeMux.
func TestNewServerUsesOwnMux(t *testing.T) {
	srv := newServer()
	if srv.Handler == nil || srv.Handler == http.DefaultServeMux {
		t.Fatalf("server handler = %v, want the server's own mux", srv.Handler)
	}
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/debug/vars", nil))
	if w.Code == http.StatusOK {
		t.Fatalf("/debug/vars is served: %s", w.Body.String())
	}
	if srv.ReadHeaderTimeout == 0 || srv.WriteTimeout == 0 || srv.MaxHeaderBytes == 0 {
		t.Error("server timeouts or header limit not set")
	}
}
