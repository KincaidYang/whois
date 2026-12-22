package serverlist

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/KincaidYang/whois/internal/metrics"
)

// bootstrapResponse is the common structure of the IANA RDAP bootstrap
// files (RFC 9224). Services is a pointer so a file without the member is
// told apart from one that has it.
type bootstrapResponse struct {
	Services *[][]json.RawMessage `json:"services"`
}

// maxBootstrapResponseSize caps how much we read from an IANA bootstrap file,
// matching the limit on WHOIS/RDAP upstream reads (the dns.json file, the
// largest of the four, is around 200 KB).
const maxBootstrapResponseSize = 2 << 20 // 2 MiB

var ianaBootstrapURLs = map[string]string{
	"dns":  "https://data.iana.org/rdap/dns.json",
	"ipv4": "https://data.iana.org/rdap/ipv4.json",
	"ipv6": "https://data.iana.org/rdap/ipv6.json",
	"asn":  "https://data.iana.org/rdap/asn.json",
}

// UserAgent, when set, returns the User-Agent sent with bootstrap fetches.
// The service sets it at startup; left nil (the list generator, tests), Go's
// default applies.
var UserAgent func() string

// fetchBootstrap fetches one IANA bootstrap file and checks it with
// parseBootstrap. Returns a map of identifier → RDAP base URL.
func fetchBootstrap(ctx context.Context, client *http.Client, category, fileURL string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, err
	}
	if UserAgent != nil {
		req.Header.Set("User-Agent", UserAgent())
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d from %s", resp.StatusCode, fileURL)
	}

	// Read one byte past the limit so an oversized response is detected and
	// rejected rather than silently truncated.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBootstrapResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBootstrapResponseSize {
		return nil, fmt.Errorf("bootstrap response from %s exceeds %d bytes", fileURL, maxBootstrapResponseSize)
	}
	return parseBootstrap(category, body)
}

// parseBootstrap reads one bootstrap file and returns identifier → RDAP base
// URL. A fetched category replaces the active one whole (see
// commitBootstrap), so the file must be usable whole: any malformed service,
// identifier or URL, an identifier given two different servers, overlapping
// ASN ranges, or no entries at all reject the file, and the category keeps
// its last good table. Skipping the bad part instead would silently drop
// those entries from the index.
func parseBootstrap(category string, body []byte) (map[string]string, error) {
	var bootstrap bootstrapResponse
	if err := json.Unmarshal(body, &bootstrap); err != nil {
		return nil, err
	}
	if bootstrap.Services == nil {
		return nil, errors.New(`no "services" member`)
	}

	result := make(map[string]string)
	var asns []asnRangeEntry
	for i, service := range *bootstrap.Services {
		if len(service) != 2 {
			return nil, fmt.Errorf("service %d: %d members, want 2", i, len(service))
		}
		var identifiers, urls []string
		if err := json.Unmarshal(service[0], &identifiers); err != nil || len(identifiers) == 0 {
			return nil, fmt.Errorf("service %d: no identifier list", i)
		}
		if err := json.Unmarshal(service[1], &urls); err != nil || len(urls) == 0 {
			return nil, fmt.Errorf("service %d: no URL list", i)
		}
		serverURL, err := pickServerURL(urls)
		if err != nil {
			return nil, fmt.Errorf("service %d: %w", i, err)
		}

		for _, id := range identifiers {
			key, err := checkIdentifier(category, id)
			if err != nil {
				return nil, fmt.Errorf("service %d: %w", i, err)
			}
			if prev, dup := result[key]; dup && prev != serverURL {
				return nil, fmt.Errorf("%q listed for both %s and %s", id, prev, serverURL)
			}
			result[key] = serverURL
			if category == "asn" {
				lower, upper, _ := parseASNKey(key)
				asns = append(asns, asnRangeEntry{lower: lower, upper: upper})
			}
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no entries")
	}
	slices.SortFunc(asns, func(a, b asnRangeEntry) int { return cmp.Compare(a.lower, b.lower) })
	for i := 1; i < len(asns); i++ {
		if asns[i].lower <= asns[i-1].upper {
			return nil, fmt.Errorf("ASN ranges %d-%d and %d-%d overlap", asns[i-1].lower, asns[i-1].upper, asns[i].lower, asns[i].upper)
		}
	}
	return result, nil
}

// pickServerURL returns the service's HTTPS URL if it has one, else its first
// URL. Every URL must be an absolute http(s) base URL ending in "/" (RFC 9224
// section 3): queries are formed by appending "domain/…" and the like to it.
func pickServerURL(urls []string) (string, error) {
	chosen := ""
	for _, u := range urls {
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") ||
			parsed.Host == "" || parsed.User != nil || !strings.HasSuffix(parsed.Path, "/") ||
			parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", fmt.Errorf("invalid base URL %q", u)
		}
		if chosen == "" || (parsed.Scheme == "https" && !strings.HasPrefix(chosen, "https:")) {
			chosen = u
		}
	}
	return chosen, nil
}

// checkIdentifier validates one identifier of the given category and returns
// it as the index key: a lowercase domain name for dns, a masked prefix of the
// right family for ipv4/ipv6, "N" or "N-M" with N <= M for asn.
func checkIdentifier(category, id string) (string, error) {
	switch category {
	case "dns":
		key := strings.ToLower(id)
		if !isDomainName(key) {
			return "", fmt.Errorf("invalid domain %q", id)
		}
		return key, nil
	case "ipv4", "ipv6":
		p, err := netip.ParsePrefix(id)
		if err != nil || p != p.Masked() || p.Addr().Is4() != (category == "ipv4") || p.Addr().Is4In6() {
			return "", fmt.Errorf("invalid %s prefix %q", category, id)
		}
		return id, nil
	case "asn":
		if _, _, ok := parseASNKey(id); !ok {
			return "", fmt.Errorf("invalid ASN range %q", id)
		}
		return id, nil
	}
	return "", fmt.Errorf("unknown category %q", category)
}

// isDomainName reports whether s is a lowercase LDH domain name (A-labels
// allowed) whose last label is not all digits, so the index can never take
// it for an ASN.
func isDomainName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// FetchIANA fetches all four IANA bootstrap files. Results are keyed by
// category so the caller can commit each independently; categories that fail
// to fetch are absent from the map and listed in failed, so the caller can
// report a partial update rather than a clean success.
func FetchIANA(ctx context.Context, client *http.Client) (perCategory map[string]map[string]string, failed []string) {
	perCategory = make(map[string]map[string]string)
	for category, fileURL := range ianaBootstrapURLs {
		data, err := fetchBootstrap(ctx, client, category, fileURL)
		if err != nil {
			slog.Warn("RDAP bootstrap fetch failed", "category", category, "err", err)
			failed = append(failed, category)
			continue
		}
		perCategory[category] = data
		slog.Debug("RDAP bootstrap fetched", "category", category, "entries", len(data))
	}
	return perCategory, failed
}

// commitBootstrap folds one round of per-category fetch results into
// lastGood and rebuilds the active index: each category from its last good
// fetch, replaced whole, or from the compiled baseline if it never fetched
// (see setActive). An entry IANA has withdrawn is gone with the next
// successful fetch of its category, and a category whose refresh failed keeps
// serving its most recent successful fetch instead of reverting to the
// compiled baseline. With consecutive failures that data can be several
// intervals stale — staleness is unbounded, traded for availability; each
// failed round is visible in the logs and the refresh metric. It returns the
// outcome label for the metric — "failure" (nothing fetched, index
// untouched), "partial" or "success" — and the number of entries in the
// rebuilt index.
func commitBootstrap(lastGood, perCategory map[string]map[string]string, failed []string) (outcome string, entries int) {
	if len(perCategory) == 0 {
		return "failure", 0
	}
	maps.Copy(lastGood, perCategory)
	entries = setActive(lastGood)
	if len(failed) > 0 {
		return "partial", entries
	}
	return "success", entries
}

// A round that failed, wholly or in part, is retried after bootstrapRetryMin,
// doubling with each further failure up to bootstrapRetryMax.
const (
	bootstrapRetryMin = 5 * time.Minute
	bootstrapRetryMax = time.Hour
)

// nextRefresh returns the wait before the next round after the given number
// of consecutive failed ones: the regular interval after a success, the retry
// delay otherwise, never more than the interval.
func nextRefresh(interval time.Duration, failures int) time.Duration {
	if failures == 0 {
		return interval
	}
	delay := bootstrapRetryMin
	for i := 1; i < failures && delay < bootstrapRetryMax; i++ {
		delay *= 2
	}
	return min(delay, bootstrapRetryMax, interval)
}

// StartBootstrapRefresh fetches IANA data immediately on startup, then
// refreshes on the given interval, sooner after a failed round (see
// nextRefresh). Stops when ctx is cancelled.
// interval must be positive; callers should guard with interval > 0.
func StartBootstrapRefresh(ctx context.Context, client *http.Client, interval time.Duration) {
	if interval <= 0 {
		return
	}
	// lastGood holds each category's most recent successful fetch. refresh
	// only ever runs on the single goroutine below, so no locking is needed.
	lastGood := make(map[string]map[string]string)
	refresh := func() (ok bool) {
		fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		perCategory, failed := FetchIANA(fetchCtx, client)
		outcome, entries := commitBootstrap(lastGood, perCategory, failed)
		metrics.BootstrapRefreshTotal.WithLabelValues(outcome).Inc()
		switch outcome {
		case "failure":
			slog.Warn("RDAP bootstrap: no data fetched, retaining current index")
		case "partial":
			slog.Warn("RDAP bootstrap partially updated; failed categories retain last-known-good data",
				"failed", failed, "entries", entries)
		default:
			metrics.BootstrapLastFetchTimestamp.Set(float64(time.Now().Unix()))
			slog.Info("RDAP bootstrap index updated", "entries", entries)
		}
		return outcome == "success"
	}

	// Initial fetch at startup (non-blocking).
	go func() {
		failures := 0
		for {
			if refresh() {
				failures = 0
			} else {
				failures++
			}
			timer := time.NewTimer(nextRefresh(interval, failures))
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
	}()
}
