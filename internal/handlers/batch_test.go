package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/utils"
)

// TestRunBatchDeadlineWhileQueued verifies a query that is still waiting for
// a concurrency slot when the deadline expires reports the deadline instead
// of running. The unbuffered semaphore has no receiver, so the select can
// only pick ctx.Done(): the test covers that case on every run, where the
// already-expired test in the root package reaches it only when the select
// happens to choose it over a free slot.
func TestRunBatchDeadlineWhileQueued(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results := runBatch(ctx, []string{"a.cn", "b.cn"}, make(chan struct{}))
	for _, item := range results {
		if item.Status != http.StatusInternalServerError {
			t.Errorf("%s: expected 500 for expired deadline, got %d", item.Query, item.Status)
		}
		if !strings.Contains(string(item.Error), "deadline expired") {
			t.Errorf("%s: expected deadline detail, got: %s", item.Query, item.Error)
		}
	}
}

// TestRunBatchSizeLimit verifies results past maxBatchResults are replaced by
// an error, and the ones that fit are kept.
func TestRunBatchSizeLimit(t *testing.T) {
	old := config.CacheManager
	config.CacheManager = utils.NewMemoryCache(100, time.Minute, 0)
	t.Cleanup(func() { config.CacheManager = old })

	big := `"` + strings.Repeat("a", maxBatchResults/4) + `"` // three fit, four don't
	if err := config.CacheManager.Set(t.Context(), CacheKeyPrefix+"big.com", big, time.Minute); err != nil {
		t.Fatal(err)
	}
	ok, refused := 0, 0
	for _, item := range RunBatch(t.Context(), []string{"big.com", "big.com", "big.com", "big.com", "big.com", "big.com"}) {
		switch {
		case item.Status == http.StatusOK && len(item.Data) == len(big):
			ok++
		case item.Status == http.StatusInternalServerError && item.Data == nil && strings.Contains(string(item.Error), "size limit"):
			refused++
		default:
			t.Errorf("unexpected item: status %d, %d data bytes, error %s", item.Status, len(item.Data), item.Error)
		}
	}
	if ok != 3 || refused != 3 {
		t.Errorf("%d results and %d refusals, want 3 and 3", ok, refused)
	}
}

// TestCallQueryRefusesOversizedResult verifies a result over maxResultBytes
// fails the query rather than being cached and copied around.
func TestCallQueryRefusesOversizedResult(t *testing.T) {
	for size, wantErr := range map[int]bool{maxResultBytes: false, maxResultBytes + 1: true} {
		outcome, err := callQuery(t.Context(), "k", func(context.Context) (queryOutcome, error) {
			return queryOutcome{body: strings.Repeat("a", size)}, nil
		})
		if (err != nil) != wantErr || (wantErr && outcome.body != "") {
			t.Errorf("%d bytes: err = %v, body of %d bytes", size, err, len(outcome.body))
		}
	}
}
