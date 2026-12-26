package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/handlers"
	"github.com/KincaidYang/whois/internal/mcp"
	"github.com/KincaidYang/whois/internal/metrics"
	"github.com/KincaidYang/whois/internal/serverlist"
	"github.com/KincaidYang/whois/internal/utils"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// statusWriter wraps http.ResponseWriter to capture the written status code.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.code = code
	sw.ResponseWriter.WriteHeader(code)
}

// Unwrap exposes the underlying writer to http.ResponseController, so
// optional interfaces like http.Flusher keep working through the wrapper.
func (sw *statusWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

// withRequestID attaches a request ID to every request: an inbound
// X-Request-ID header is reused when it passes validation, otherwise a fresh
// ID is generated. The ID is echoed on the response and stored in the request
// context so *Context slog calls carry it (see utils.ContextHandler).
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !utils.IsValidRequestID(id) {
			id = utils.NewRequestID()
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(utils.WithRequestID(r.Context(), id)))
	})
}

// bearerPrefix is the Authorization header scheme prefix; the scheme name is
// compared case-insensitively (RFC 9110 section 11.1).
const bearerPrefix = "Bearer "

// requestClient returns the configured client whose API key the request
// presents as "Authorization: Bearer <key>" or "X-API-Key: <key>", or nil.
// Both headers are checked, so a stale bearer token does not mask a valid
// X-API-Key.
func requestClient(r *http.Request) *config.AuthClient {
	if auth := r.Header.Get("Authorization"); len(auth) > len(bearerPrefix) &&
		strings.EqualFold(auth[:len(bearerPrefix)], bearerPrefix) {
		if client := clientForKey(auth[len(bearerPrefix):]); client != nil {
			return client
		}
	}
	return clientForKey(r.Header.Get("X-API-Key"))
}

// clientForKey returns the configured client whose key matches, comparing
// every entry with subtle.ConstantTimeCompare so the match outcome leaks
// nothing about a key's contents through timing. The length of a configured
// key is not constant-time-protected (ConstantTimeCompare returns early when
// the lengths differ), which is acceptable: key length is not a useful secret.
// The empty key never matches: it is what a request with no credentials
// presents.
func clientForKey(key string) *config.AuthClient {
	if key == "" {
		return nil
	}
	var matched *config.AuthClient
	for i := range config.AuthClients {
		if subtle.ConstantTimeCompare([]byte(key), []byte(config.AuthClients[i].Key)) == 1 {
			matched = &config.AuthClients[i]
		}
	}
	return matched
}

// withAuth enforces API key authentication when auth.keys is configured
// (empty keys leave the service open). Only /health and /ready are exempt so
// liveness probes keep working; everything else — queries, /mcp, /metrics,
// /info, /openapi.json — requires a key: an instance that enables auth is not
// meant to be publicly enumerable at all.
//
// Authenticated requests carry the client name in the request context, so
// request-path logs name the caller, and are counted per client in
// whois_client_requests_total.
func withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(config.AuthClients) == 0 || r.URL.Path == "/health" || r.URL.Path == "/ready" {
			next.ServeHTTP(w, r)
			return
		}
		// Nothing behind a key may be stored by a shared cache: one serving
		// it to another caller would skip the key check and the rate limit.
		// The API key travels in a custom header, which (unlike
		// Authorization) gives no such protection by itself. Responses
		// meant to be cached replace this with their own private max-age.
		w.Header().Set("Cache-Control", "private, no-store")
		client := requestClient(r)
		if client == nil {
			utils.WriteUnauthorized(w)
			metrics.ClientRequestsTotal.WithLabelValues("unauthenticated", "401").Inc()
			return
		}
		if client.Limiter != nil {
			reservation := client.Limiter.Reserve()
			if delay := reservation.Delay(); delay > 0 {
				reservation.Cancel()
				slog.WarnContext(r.Context(), "per-key rate limit reached", "client", client.Name, "path", r.URL.Path)
				utils.WriteRateLimitedAfter(w, delay)
				metrics.ClientRequestsTotal.WithLabelValues(client.Name, "429").Inc()
				return
			}
		}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		ctx := config.WithAuthClient(utils.WithClient(r.Context(), client.Name), client)
		next.ServeHTTP(sw, r.WithContext(ctx))
		metrics.ClientRequestsTotal.WithLabelValues(client.Name, strconv.Itoa(sw.code)).Inc()
	})
}

// withCORS allows cross-origin browser access: every response carries
// Access-Control-Allow-Origin and preflight OPTIONS requests are answered
// directly.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-ID, X-Cache, ETag, Retry-After")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			// Mcp-Method and Mcp-Name are mandatory on every /mcp request from
			// protocol revision 2026-07-28 on, so browser-based MCP clients
			// cannot reach the endpoint at all unless preflight allows them.
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, If-None-Match, X-Request-ID, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID")
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// maxMCPBody bounds the /mcp request body. MCP JSON-RPC calls (including
// whois_batch_lookup) are small; 256 KiB leaves generous headroom while
// preventing an unbounded read.
const maxMCPBody = 256 << 10 // 256 KiB

// maxBytes wraps a handler so its request body is capped at n bytes.
func maxBytes(next http.Handler, n int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}

// admitMCP takes a concurrency slot for a whole /mcp exchange (handlers.Admit)
// and gives it back once the response has been written. The tools only see the
// time their query takes; without this, requests that don't query (listings,
// cached answers) and clients that read slowly would not count at all.
func admitMCP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, release, ok := handlers.Admit(r.Context())
		if !ok {
			slog.WarnContext(ctx, "rate limit reached", "path", r.URL.Path)
			utils.WriteRateLimited(w)
			metrics.HTTPRequestsTotal.WithLabelValues("mcp", "429").Inc()
			return
		}
		defer release()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// limitMCPBatch holds a JSON-RPC batch on /mcp to the rules of /batch. The
// go-sdk still accepts batches from clients that speak protocol 2025-03-26
// (the version it assumes when MCP-Protocol-Version is absent), of any length
// that fits the body, and runs every message in them. Here a batch may
//
//   - carry at most batch.maxItems messages and look up as many names,
//   - carry more than one tools/call only when batch.enabled is set, and
//   - run only if the key can pay one rate-limit token per tools/call, as for
//     the same calls sent one by one. withAuth has already charged the first;
//     this charges the rest.
//
// Bodies that are not a JSON array pass through untouched, and so do requests
// whose protocol version forbids batching and batches holding an invalid
// message: the SDK rejects those whole, so nothing runs and nothing is charged.
func limitMCPBatch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !mcpVersionAllowsBatch(r.Header.Get("Mcp-Protocol-Version")) {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			// Hand the SDK what was read plus the error, so it answers an
			// oversized or broken body exactly as it would without us.
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), errReader{err}))
			next.ServeHTTP(w, r)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		batch, err := inspectMCPBatch(body)
		if err != nil {
			// The SDK's decoder is more lenient in places. A batch this one
			// can't read can't be counted, so it must not run.
			utils.HandleHTTPError(w, utils.ErrorTypeBadRequest, "Invalid JSON-RPC batch.")
			return
		}
		if batch.calls > 1 && !config.BatchEnabled {
			utils.WriteBatchDisabled(w)
			return
		}
		if max(batch.messages, batch.lookups) > config.BatchMaxItems {
			utils.HandleHTTPError(w, utils.ErrorTypeBadRequest,
				"Too many messages or queries in one JSON-RPC batch: the limit on this instance is "+strconv.Itoa(config.BatchMaxItems)+".")
			return
		}

		client := config.AuthClientFromContext(r.Context())
		retryAfter, tooLarge := client.ChargeBatch(time.Now(), batch.calls)
		switch {
		case tooLarge:
			utils.WriteRateLimitedBatch(w)
			return
		case retryAfter > 0:
			slog.WarnContext(r.Context(), "per-key rate limit reached", "client", client.Name, "path", r.URL.Path)
			utils.WriteRateLimitedAfter(w, retryAfter)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// mcpFirstNoBatchVersion is the first MCP protocol version that forbids JSON-RPC
// batches; the go-sdk rejects a batch sent with it or any later version.
const mcpFirstNoBatchVersion = "2025-06-18"

// mcpVersionAllowsBatch mirrors the go-sdk's check: it accepts a batch when
// the MCP-Protocol-Version header is absent (it then assumes 2025-03-26) or
// names a supported version older than 2025-06-18. Unsupported versions are
// rejected by the SDK before any message runs.
func mcpVersionAllowsBatch(v string) bool {
	return v == "" || (v < mcpFirstNoBatchVersion && slices.Contains(sdkmcp.SupportedProtocolVersions(), v))
}

// mcpBatch is what limitMCPBatch needs to know about a JSON-RPC batch.
type mcpBatch struct {
	messages int
	calls    int // tools/call requests
	lookups  int // names those calls look up
}

// inspectMCPBatch counts what a JSON-RPC batch body holds. The counts are zero
// when the body is not a batch, or one the SDK will reject before running
// anything because a message in it is invalid: messages are decoded with the
// SDK's own jsonrpc.DecodeMessage, as the transport does. The error means the
// body starts like a batch but is not valid JSON.
func inspectMCPBatch(body []byte) (mcpBatch, error) {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return mcpBatch{}, nil
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(trimmed, &raws); err != nil {
		return mcpBatch{}, err
	}
	batch := mcpBatch{messages: len(raws)}
	if batch.messages > config.BatchMaxItems {
		return batch, nil // refused for that alone
	}
	for _, raw := range raws {
		msg, err := jsonrpc.DecodeMessage(raw)
		if err != nil {
			return mcpBatch{}, nil
		}
		req, ok := msg.(*jsonrpc.Request)
		if !ok || !req.IsCall() || req.Method != "tools/call" {
			continue
		}
		batch.calls++
		var params struct {
			Arguments struct {
				Queries []json.RawMessage `json:"queries"`
			} `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &params) // the tool reports bad arguments
		batch.lookups += max(len(params.Arguments.Queries), 1)
	}
	return batch, nil
}

// errReader is an io.Reader that always fails with err.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// newServerHandler builds the server's routes and middleware. It uses its
// own ServeMux rather than http.DefaultServeMux: packages register debug
// routes on the default mux as an import side effect (client_golang imports
// expvar, which adds /debug/vars), and those must not be served.
func newServerHandler() http.Handler {
	mux := http.NewServeMux()
	registerRoutes(mux)
	return withRequestID(withCORS(withAuth(mux)))
}

// newServer configures the HTTP server: its routes and middleware
// (newServerHandler) and the connection timeouts and limits.
func newServer() *http.Server {
	return &http.Server{
		Addr:    fmt.Sprintf(":%d", config.Port),
		Handler: newServerHandler(),
		// WriteTimeout must exceed the upstream query timeout (WHOIS/RDAP
		// each allow up to 10s), since the handler queries upstream
		// synchronously before writing the response.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       120 * time.Second,
		// Queries arrive as URL paths with no cookies or auth headers, so
		// anything beyond a few KB of headers is abuse, not a real client.
		MaxHeaderBytes: 16 << 10, // 16 KiB
	}
}

// newMetricsServer returns the server for server.metricsAddr, or nil when it
// is unset. It serves only /metrics, without API key authentication: the
// address is meant to be reachable by the Prometheus scraper alone (loopback
// or an internal interface). That is why the per-client metrics
// (metrics.ClientRegistry) are served here and not on the main port, where
// every API key could read every other client's name and request counts.
func newMetricsServer() *http.Server {
	if config.MetricsAddr == "" {
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler(prometheus.Gatherers{prometheus.DefaultGatherer, metrics.ClientRegistry}))
	return &http.Server{
		Addr:              config.MetricsAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10, // 16 KiB
	}
}

// maxMetricsRequests caps the /metrics responses in progress. Each one gathers
// and encodes every metric; a few scrapers never need more. Past it the answer
// is 503.
const maxMetricsRequests = 10

// metricsHandler serves the metrics g gathers, along with the handler's own.
func metricsHandler(g prometheus.Gatherer) http.Handler {
	return promhttp.InstrumentMetricHandler(prometheus.DefaultRegisterer,
		promhttp.HandlerFor(g, promhttp.HandlerOpts{MaxRequestsInFlight: maxMetricsRequests}))
}

// startMetricsServer binds server.metricsAddr and serves /metrics on it in
// the background. It returns nil, nil when the setting is unset, and the
// bind error (address in use, permission) when it fails, so startup can stop.
// The returned server's Addr is the bound address.
func startMetricsServer() (*http.Server, error) {
	srv := newMetricsServer()
	if srv == nil {
		return nil, nil
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	srv.Addr = ln.Addr().String()
	slog.Info("metrics server listening", "addr", srv.Addr)
	go serveMetrics(srv, ln)
	return srv, nil
}

// serveMetrics runs the metrics server on ln until it is shut down, logging
// any other reason it stops (the listener failing).
func serveMetrics(srv *http.Server, ln net.Listener) {
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		slog.Error("metrics server stopped", "err", err)
	}
}

// exit is os.Exit, replaced in tests.
var exit = os.Exit

// mustStartMetricsServer is startMetricsServer for main: a bad or busy
// server.metricsAddr stops the process.
func mustStartMetricsServer() *http.Server {
	srv, err := startMetricsServer()
	if err != nil {
		slog.Error("metrics server failed to start", "err", err)
		exit(1)
	}
	return srv
}

// shutdownMetricsServer stops srv (nil when server.metricsAddr is unset),
// letting a scrape in progress finish within ctx.
func shutdownMetricsServer(ctx context.Context, srv *http.Server) {
	if srv == nil {
		return
	}
	if err := srv.Shutdown(ctx); err != nil {
		slog.Error("metrics server shutdown error", "err", err)
	}
}

// registerRoutes attaches all endpoints to mux.
func registerRoutes(mux *http.ServeMux) {
	// Health check endpoints
	mux.HandleFunc("/health", getOnly(handlers.HandleHealth))
	mux.HandleFunc("/ready", getOnly(handlers.HandleReady))
	mux.HandleFunc("/info", getOnly(handlers.HandleInfo))

	// Prometheus metrics endpoint, unless server.metricsAddr moves it to its
	// own listener (newMetricsServer). The default registry leaves out the
	// per-client metrics.
	if config.MetricsAddr == "" {
		mux.HandleFunc("/metrics", getOnly(metricsHandler(prometheus.DefaultGatherer).ServeHTTP))
	}

	// OpenAPI 3.1 service description
	mux.HandleFunc("/openapi.json", getOnly(handlers.HandleOpenAPI))

	// MCP Streamable HTTP endpoint. Cap the body like /batch does: the go-sdk
	// transport reads the whole request into memory, so an unbounded POST would
	// otherwise be an easy amplification vector.
	mux.Handle("/mcp", maxBytes(admitMCP(limitMCPBatch(mcp.NewHandler(config.Version))), maxMCPBody))

	// Bulk query endpoint (off unless batch.enabled is set)
	mux.HandleFunc("/batch", batchHandler)

	// RFC 9082-style typed query paths. The ip path uses a rest wildcard so
	// CIDR prefixes ("/ip/192.0.2.0/24") keep their slash.
	mux.HandleFunc("/domain/{resource}", getOnly(typedHandler(utils.KindDomain)))
	mux.HandleFunc("/ip/{resource...}", getOnly(typedHandler(utils.KindIP)))
	mux.HandleFunc("/autnum/{resource}", getOnly(typedHandler(utils.KindASN)))

	// Main query handler (auto-detects the resource type)
	mux.HandleFunc("/", getOnly(handler))
}

// getOnly answers any method but GET and HEAD with 405 and an Allow header,
// for the endpoints that only read: a DELETE or PUT used to run the query
// all the same. CORS preflights (OPTIONS) are answered by withCORS before
// reaching any route.
func getOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			utils.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		next(w, r)
	}
}

// handler serves the root path, auto-detecting whether the resource is a
// domain, IP address, or ASN.
func handler(w http.ResponseWriter, r *http.Request) {
	serve(w, r, strings.TrimPrefix(r.URL.Path, "/"), "")
}

// batchHandler serves POST /batch. Like serve it occupies one concurrency
// slot and runs under the shared request timeout. Its items fan out at most
// batchConcurrency at a time (handlers.RunBatch), and each item's upstream
// query takes its own server.upstreamLimit permit like any other lookup.
func batchHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.WriteMethodNotAllowed(w, http.MethodPost)
		return
	}

	config.Wg.Add(1)
	defer config.Wg.Done()

	ctx, release, _ := handlers.Admit(r.Context())
	defer release()
	if !handlers.HasSlot(ctx) {
		slog.WarnContext(r.Context(), "rate limit reached", "path", r.URL.Path)
		utils.WriteRateLimited(w)
		metrics.HTTPRequestsTotal.WithLabelValues("batch", "429").Inc()
		return
	}

	ctx, cancel := context.WithTimeout(ctx, config.RequestTimeout)
	defer cancel()

	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	start := time.Now()
	handlers.HandleBatch(ctx, sw, r)
	metrics.HTTPRequestsTotal.WithLabelValues("batch", strconv.Itoa(sw.code)).Inc()
	metrics.HTTPRequestDuration.WithLabelValues("batch").Observe(time.Since(start).Seconds())
}

// typedHandler serves the RFC 9082-style typed paths (/domain/{resource},
// /ip/{resource}, /autnum/{resource}); want names the resource type the path
// requires.
func typedHandler(want string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, r.PathValue("resource"), want)
	}
}

// typedPathError maps a required resource type to the 400 message returned
// when the supplied resource is not of that type.
var typedPathError = map[string]string{
	utils.KindDomain: "The /domain/ path requires a valid domain name.",
	utils.KindIP:     "The /ip/ path requires a valid IPv4 or IPv6 address.",
	utils.KindASN:    "The /autnum/ path requires a valid AS number.",
}

// serve answers a single query. It occupies one concurrency slot; when none is
// free it can still answer from the cache, and is rejected with 429 only if it
// would have to query upstream or too many others are doing the same
// (handlers.Admit).
func serve(w http.ResponseWriter, r *http.Request, resource, want string) {
	config.Wg.Add(1)
	defer config.Wg.Done()

	ctx, cancel := context.WithTimeout(r.Context(), config.RequestTimeout)
	defer cancel()

	// Classify once, and query the canonical form: equivalent spellings of one
	// IP or prefix must not each get their own cache entry and upstream query.
	resourceType, resource := utils.ClassifyResource(strings.ToLower(resource))

	ctx, release, ok := handlers.Admit(ctx)
	if !ok {
		slog.WarnContext(ctx, "rate limit reached", "path", r.URL.Path)
		utils.WriteRateLimited(w)
		metrics.HTTPRequestsTotal.WithLabelValues(resourceType, "429").Inc()
		return
	}
	defer release()

	// ?raw requests the unparsed WHOIS text (domains only; RDAP-backed IP
	// and ASN lookups have no raw-text form). ?raw=0 / ?raw=false opt out.
	rawValue := r.URL.Query().Get("raw")
	raw := r.URL.Query().Has("raw") && rawValue != "0" && rawValue != "false"

	// ?refresh bypasses the cache read and overwrites the cached entry with a
	// fresh upstream result. Only honored when authentication is enabled: on
	// an open instance it would let anyone bypass the cache and hammer
	// upstream registries.
	refreshValue := r.URL.Query().Get("refresh")
	refresh := r.URL.Query().Has("refresh") && refreshValue != "0" && refreshValue != "false"

	cacheKeyPrefix := handlers.CacheKeyPrefix

	// GET and HEAD responses are buffered so a 200 gets an ETag and an
	// If-None-Match revalidation can be answered with 304 instead of the full
	// body. (For HEAD, net/http drops the body itself.)
	var cw *utils.ConditionalWriter
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		cw = utils.NewConditionalWriter(w, r.Header.Get("If-None-Match"))
		w = cw
	}
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	start := time.Now()

	switch {
	case want != "" && resourceType != want:
		utils.HandleHTTPError(sw, utils.ErrorTypeBadRequest, typedPathError[want])
	case refresh && len(config.AuthClients) == 0:
		utils.WriteRefreshRequiresAuth(sw)
	case resourceType == utils.KindIP:
		if raw {
			utils.HandleHTTPError(sw, utils.ErrorTypeBadRequest, "Raw output is only supported for domain queries.")
		} else {
			handlers.HandleIP(ctx, sw, resource, cacheKeyPrefix, refresh)
		}
	case resourceType == utils.KindASN:
		if raw {
			utils.HandleHTTPError(sw, utils.ErrorTypeBadRequest, "Raw output is only supported for domain queries.")
		} else {
			handlers.HandleASN(ctx, sw, resource, cacheKeyPrefix, refresh)
		}
	case resourceType == utils.KindDomain:
		handlers.HandleDomain(ctx, sw, resource, cacheKeyPrefix, raw, refresh)
	default:
		utils.HandleHTTPError(sw, utils.ErrorTypeBadRequest, "Invalid input. Please provide a valid domain, IP, or ASN.")
	}

	code := sw.code
	if cw != nil {
		code = cw.Finish()
	}

	metrics.HTTPRequestsTotal.WithLabelValues(resourceType, strconv.Itoa(code)).Inc()
	if handlers.HasSlot(ctx) || code != http.StatusTooManyRequests {
		// A rejection says nothing about how long a query takes.
		metrics.HTTPRequestDuration.WithLabelValues(resourceType).Observe(time.Since(start).Seconds())
	}
}

// The bootstrap fetch identifies itself like the RDAP queries do. Wired here
// because serverlist is also used by the list generator, which has no
// service configuration; the function is called per fetch, after config.Load
// has set the version.
func init() {
	serverlist.UserAgent = config.UserAgent
}

func main() {
	// Load configuration and initialize logger, Redis client and cache.
	config.Load()

	// Start RDAP bootstrap refresh (initial fetch + periodic updates).
	// Disabled when BootstrapInterval is 0 or unset.
	if config.BootstrapInterval > 0 {
		bootstrapCtx, bootstrapCancel := context.WithCancel(context.Background())
		defer bootstrapCancel()
		serverlist.StartBootstrapRefresh(bootstrapCtx, config.HttpClient, config.BootstrapInterval)
	}

	// Bind the metrics listener first, so a bad or busy server.metricsAddr
	// stops startup before the main port accepts any request.
	metricsSrv := mustStartMetricsServer()

	srv := newServer()

	go func() {
		slog.Info("server listening", "port", config.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server failed to start", "err", err)
			os.Exit(1)
		}
	}()

	// Wait for shutdown signal, then stop accepting new requests before
	// draining the in-flight ones: under sustained traffic the wait group
	// never reaches zero while the listener keeps admitting requests (and
	// waiting concurrently with new Add calls misuses the WaitGroup).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	slog.Info("shutdown signal received, draining in-flight requests")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), config.RequestTimeout+5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "err", err)
	}
	shutdownMetricsServer(shutdownCtx, metricsSrv)

	// The listener is closed, so no new Wg.Add races this wait; it only
	// covers requests Shutdown may have given up on, and is bounded so a
	// hung upstream cannot stall the exit forever.
	drained := make(chan struct{})
	go func() {
		config.Wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		slog.Info("all requests completed, shutting down")
	case <-time.After(5 * time.Second):
		slog.Warn("timed out waiting for in-flight requests, exiting anyway")
	}

	if c, ok := config.CacheManager.(io.Closer); ok {
		if err := c.Close(); err != nil {
			slog.Warn("cache close error", "err", err)
		}
	}
	if config.RedisClient != nil {
		if err := config.RedisClient.Close(); err != nil {
			slog.Warn("redis client close error", "err", err)
		}
	}
}
