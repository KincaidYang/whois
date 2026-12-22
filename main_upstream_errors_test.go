package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// syncBuffer is a bytes.Buffer safe to log to from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// upstreamFailures returns the "upstream query failed" records logged so far.
func (b *syncBuffer) upstreamFailures(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(b.buf.String()) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] == "upstream query failed" {
			out = append(out, rec)
		}
	}
	return out
}

func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return buf
}

// TestUpstreamErrorsCountedPerQuery verifies that a failed query shared by
// several requests is counted and logged once, with the registry's host, and
// that the host stays out of the response.
func TestUpstreamErrorsCountedPerQuery(t *testing.T) {
	logs := captureLogs(t)
	fake := withFakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond) // long enough for every request to join
		w.WriteHeader(http.StatusTooManyRequests)
	}, "192.0.2.96/27")
	host := mustHost(t, fake.URL)
	counter := metrics.UpstreamErrorsTotal.WithLabelValues("rdap", "_ip", "rate_limited")
	before := testutil.ToFloat64(counter)

	mux := newTestMux()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", "/ip/192.0.2.100", nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("got %d, want 503", w.Code)
			}
			if strings.Contains(w.Body.String(), host) {
				t.Errorf("response leaks the registry host: %s", w.Body.String())
			}
		})
	}
	wg.Wait()

	if got := testutil.ToFloat64(counter) - before; got != 1 {
		t.Errorf("counter rose by %v, want 1", got)
	}
	recs := logs.upstreamFailures(t)
	if len(recs) != 1 {
		t.Fatalf("got %d failure log records, want 1: %v", len(recs), recs)
	}
	if r := recs[0]; r["server"] != host || r["reason"] != "rate_limited" || r["protocol"] != "rdap" || r["tld"] != "_ip" {
		t.Errorf("unexpected log record: %v", r)
	}
}

// TestUpstreamErrorsByPath checks that every query path reports under its own
// protocol and tld, and that a denial is counted without a warning.
func TestUpstreamErrorsByPath(t *testing.T) {
	logs := captureLogs(t)
	withFakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/autnum/"):
			_, _ = w.Write([]byte("<html>maintenance</html>"))
		case strings.HasSuffix(r.URL.Path, "/upstreamdenied.com"):
			w.WriteHeader(http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/upstreammissing.com"):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}, "com", "64500-64510")
	withMockWhoisServer(t, "Query rate exceeded\r\n", "cn")

	tests := []struct {
		path, protocol, tld, reason string
		logged                      bool
	}{
		{"/domain/upstreambroken.com", "rdap", "com", "bad_response", true},
		{"/domain/upstreamdenied.com", "rdap", "com", "denied", false},
		{"/domain/upstreamnotice.cn", "whois", "cn", "bad_response", true},
		{"/autnum/64505", "rdap", "_asn", "bad_response", true},
	}
	want := 0
	for _, tt := range tests {
		counter := metrics.UpstreamErrorsTotal.WithLabelValues(tt.protocol, tt.tld, tt.reason)
		before := testutil.ToFloat64(counter)
		newTestMux().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", tt.path, nil))
		if got := testutil.ToFloat64(counter) - before; got != 1 {
			t.Errorf("%s: counter rose by %v, want 1", tt.path, got)
		}
		if tt.logged {
			want++
		}
		if got := len(logs.upstreamFailures(t)); got != want {
			t.Errorf("%s: %d failure log records so far, want %d", tt.path, got, want)
		}
	}

	// A not-found answer is not a failure: no new series, no log record.
	series := testutil.CollectAndCount(metrics.UpstreamErrorsTotal)
	newTestMux().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/domain/upstreammissing.com", nil))
	if got := testutil.CollectAndCount(metrics.UpstreamErrorsTotal); got != series {
		t.Errorf("not-found answer added a series (%d -> %d)", series, got)
	}
	if got := len(logs.upstreamFailures(t)); got != want {
		t.Errorf("not-found answer was logged as a failure")
	}
}

// TestUpstreamErrorsRawWhois covers ?raw=1 against a server nobody listens on.
func TestUpstreamErrorsRawWhois(t *testing.T) {
	logs := captureLogs(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	addr := mustHost(t, dead.URL)
	dead.Close()
	withWhoisServer(t, addr, "cn")

	counter := metrics.UpstreamErrorsTotal.WithLabelValues("whois", "cn", "connect")
	before := testutil.ToFloat64(counter)
	newTestMux().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/domain/upstreamrefused.cn?raw=1", nil))
	if got := testutil.ToFloat64(counter) - before; got != 1 {
		t.Errorf("counter rose by %v, want 1", got)
	}
	if recs := logs.upstreamFailures(t); len(recs) != 1 || recs[0]["server"] != addr {
		t.Errorf("want one failure log record naming %s, got %v", addr, recs)
	}
}

func mustHost(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// TestWhoisThrottledByCNNIC verifies CNNIC's throttling notice reaches the
// client as 503 upstream-rate-limited without a made-up Retry-After, is
// counted as rate_limited, and is not cached.
func TestWhoisThrottledByCNNIC(t *testing.T) {
	queries := withMockWhoisServer(t, "Queried interval is too short.\r\n", "cn")
	counter := metrics.UpstreamErrorsTotal.WithLabelValues("whois", "cn", "rate_limited")
	before := testutil.ToFloat64(counter)

	for range 2 {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/whoisthrottledtest.cn", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "#upstream-rate-limited") {
			t.Errorf("body = %s, want the upstream-rate-limited problem type", rec.Body.String())
		}
		if got := rec.Header().Get("Retry-After"); got != "" {
			t.Errorf("Retry-After = %q, want none", got)
		}
	}
	if got := queries.Load(); got != 2 {
		t.Errorf("registry queried %d times, want 2 (not cached)", got)
	}
	if got := testutil.ToFloat64(counter) - before; got != 2 {
		t.Errorf("rate_limited counted %v times, want 2", got)
	}
}
