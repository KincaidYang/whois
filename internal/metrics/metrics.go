package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// ClientRegistry holds the metrics that name API key clients. It is separate
// from the default registry so that /metrics on the main port, which any key
// can read, never includes them: only the server.metricsAddr listener gathers
// both.
var ClientRegistry = prometheus.NewRegistry()

var (
	// HTTPRequestsTotal counts completed HTTP requests by resource type and HTTP status code.
	HTTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_http_requests_total",
			Help: "Total number of HTTP requests by resource type and status code.",
		},
		[]string{"type", "status_code"},
	)

	// HTTPRequestDuration tracks the latency of HTTP requests by resource type.
	HTTPRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "whois_http_request_duration_seconds",
			Help:    "HTTP request latency by resource type.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"type"},
	)

	// ClientRequestsTotal counts completed HTTP requests by authenticated
	// client name and status code. Only populated when API key authentication
	// is enabled; requests that fail authentication are counted under the
	// client label "unauthenticated". Served on server.metricsAddr only (see
	// ClientRegistry).
	ClientRequestsTotal = promauto.With(ClientRegistry).NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_client_requests_total",
			Help: "Total HTTP requests by authenticated client and status code (auth enabled only).",
		},
		[]string{"client", "status_code"},
	)

	// CacheRequestsTotal counts cache lookups by backend (memory/redis) and result (hit/miss/error).
	CacheRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_cache_requests_total",
			Help: "Total cache lookups by backend and result.",
		},
		[]string{"backend", "result"},
	)

	// CacheEvictionsTotal counts cache evictions by backend.
	CacheEvictionsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_cache_evictions_total",
			Help: "Total cache evictions by backend.",
		},
		[]string{"backend"},
	)

	// UpstreamDuration tracks how long upstream RDAP or WHOIS queries take by protocol and TLD.
	// For IP queries the tld label is "_ip"; for ASN queries it is "_asn".
	UpstreamDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "whois_upstream_duration_seconds",
			Help:    "Upstream RDAP/WHOIS query latency by protocol and TLD.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"protocol", "tld"},
	)

	// UpstreamErrorsTotal counts failed upstream queries by protocol, TLD (the
	// same values as UpstreamDuration) and reason: rate_limited, denied,
	// timeout, connect or bad_response. A not-found answer is not a failure.
	UpstreamErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_upstream_errors_total",
			Help: "Failed upstream RDAP/WHOIS queries by protocol, TLD and reason.",
		},
		[]string{"protocol", "tld", "reason"},
	)

	// UpstreamInFlight is the number of upstream WHOIS/RDAP queries currently
	// holding a server.upstreamLimit permit. Queries waiting for a permit are
	// not counted.
	UpstreamInFlight = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "whois_upstream_queries_in_flight",
			Help: "Upstream RDAP/WHOIS queries currently running (bounded by server.upstreamLimit).",
		},
	)

	// BootstrapRefreshTotal counts IANA bootstrap refresh attempts by result (success/failure/partial).
	BootstrapRefreshTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "whois_bootstrap_refresh_total",
			Help: "IANA RDAP bootstrap refresh attempts by result.",
		},
		[]string{"result"},
	)

	// BootstrapLastFetchTimestamp is the Unix timestamp of the last successful IANA bootstrap fetch.
	// Age in seconds can be computed in PromQL as: time() - whois_bootstrap_last_fetch_timestamp_seconds
	BootstrapLastFetchTimestamp = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "whois_bootstrap_last_fetch_timestamp_seconds",
			Help: "Unix timestamp of the last successful IANA bootstrap fetch. 0 if never fetched.",
		},
	)
)
