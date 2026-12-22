package serverlist

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestBootstrapRetriesAfterFailure verifies a failed round is retried within
// minutes, backing off to an hour, instead of after a whole interval: a
// service started while IANA was unreachable ran on its compiled tables for a
// day.
func TestBootstrapRetriesAfterFailure(t *testing.T) {
	swapBootstrapURLs(t, map[string]string{"dns": "https://iana.invalid/dns.json"})
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var rounds []time.Duration
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rounds = append(rounds, time.Since(start))
			return nil, errors.New("unreachable")
		})}
		ctx, cancel := context.WithCancel(t.Context())
		StartBootstrapRefresh(ctx, client, 24*time.Hour)
		time.Sleep(4 * time.Hour)
		cancel()
		synctest.Wait()

		want := []time.Duration{0, 5 * time.Minute, 15 * time.Minute, 35 * time.Minute, 75 * time.Minute, 135 * time.Minute, 195 * time.Minute}
		if !slices.Equal(rounds, want) {
			t.Errorf("rounds at %v, want %v", rounds, want)
		}
	})
}

// TestBootstrapReturnsToIntervalAfterSuccess verifies a successful retry ends
// the backing off: the next round is a whole interval later.
func TestBootstrapReturnsToIntervalAfterSuccess(t *testing.T) {
	swapBootstrapURLs(t, map[string]string{"dns": "https://iana.invalid/dns.json"})
	t.Cleanup(func() { setActive(nil) })
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var rounds []time.Duration
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rounds = append(rounds, time.Since(start))
			if len(rounds) <= 2 {
				return nil, errors.New("unreachable")
			}
			body := `{"services":[[["zzretry"],["https://retry.example/rdap/"]]]}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		StartBootstrapRefresh(ctx, client, 24*time.Hour)
		time.Sleep(25 * time.Hour)
		cancel()
		synctest.Wait()

		want := []time.Duration{0, 5 * time.Minute, 15 * time.Minute, 24*time.Hour + 15*time.Minute}
		if !slices.Equal(rounds, want) {
			t.Errorf("rounds at %v, want %v", rounds, want)
		}
	})
}

func TestNextRefresh(t *testing.T) {
	for _, tc := range []struct {
		interval time.Duration
		failures int
		want     time.Duration
	}{
		{24 * time.Hour, 0, 24 * time.Hour},
		{24 * time.Hour, 1, 5 * time.Minute},
		{24 * time.Hour, 1000, time.Hour},
		{time.Minute, 3, time.Minute}, // never slower than the interval
	} {
		if got := nextRefresh(tc.interval, tc.failures); got != tc.want {
			t.Errorf("nextRefresh(%v, %d) = %v, want %v", tc.interval, tc.failures, got, tc.want)
		}
	}
}
