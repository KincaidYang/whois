package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KincaidYang/whois/internal/netguard"
	"github.com/KincaidYang/whois/internal/utils"
	"github.com/redis/go-redis/v9"
	"go.yaml.in/yaml/v4"
	"golang.org/x/time/rate"
)

// discardLogger is a logger that discards all log messages
type discardLogger struct{}

func (l *discardLogger) Printf(ctx context.Context, format string, v ...any) {
	// Discard all log messages
}

// TLSHandshakeTimeout bounds the TLS handshake with an RDAP server or proxy.
// The request timeout alone does not: net/http keeps a connection attempt
// going after the request that started it has given up, so a server that
// accepts the connection but never completes the handshake would hold a
// socket and a goroutine indefinitely.
const TLSHandshakeTimeout = 10 * time.Second

var (
	// Version information - read from build info (Go 1.18+)
	Version   string
	BuildTime string
	GitCommit string

	// redisClient is the Redis client
	RedisClient *redis.Client
	// CacheManager is the unified cache interface with fallback support
	CacheManager utils.Cache
	// CacheExpiration is the cache duration
	CacheExpiration time.Duration
	// HttpClient is used to set the timeout for rdapQuery. RDAP queries hit
	// the same small set of registry servers repeatedly, so the transport
	// keeps idle connections around for reuse instead of redialing.
	//
	// Connections and redirects go through netguard, so an upstream answer or
	// resolution can never steer a query to loopback, a private network or a
	// metadata endpoint.
	//
	// Protocols offers HTTP/2 alongside HTTP/1.1 (ALPN): servers that support
	// it multiplex concurrent queries over one connection, the rest keep
	// answering over HTTP/1.1. It has to be set explicitly because the custom
	// DialContext makes net/http fall back to HTTP/1.1 only.
	HttpClient = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   netguard.Control,
			}).DialContext,
			TLSHandshakeTimeout: TLSHandshakeTimeout,
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
			Protocols:           httpProtocols(),
			HTTP2:               http2Config(),

			MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		},
		CheckRedirect: netguard.CheckRedirect,
	}
	// Wg is used to wait for all goroutines to finish
	Wg sync.WaitGroup
	// Port is used to set the port the server listens on
	Port int
	// RateLimit is used to set the number of concurrent requests
	RateLimit          int
	ConcurrencyLimiter chan struct{}
	// CacheOnlyLimiter caps the requests served from the cache while every
	// ConcurrencyLimiter slot is taken; see handlers.Admit.
	CacheOnlyLimiter chan struct{}
	// UpstreamLimit caps how many upstream WHOIS/RDAP queries run at once.
	// Each query holds an UpstreamLimiter permit while it runs, however many
	// requests share its result and whether they came in singly, in a batch
	// or over MCP — the request-level ConcurrencyLimiter cannot bound that,
	// since one batch request fans out into several queries.
	UpstreamLimit   int
	UpstreamLimiter chan struct{}
	// MetricsAddr is the separate listen address for /metrics; empty serves
	// /metrics on the main port.
	MetricsAddr string
	// ProxyServer is the proxy server
	ProxyServer string
	// ProxyUsername is the username for the proxy server
	ProxyUsername string
	// ProxyPassword is the password for the proxy server
	ProxyPassword string
	// ProxySuffixes is the list of TLDs that use a proxy server
	ProxySuffixes []string
	// Cache configuration
	RequireRedis        bool
	MemoryMaxSize       int
	MemoryMaxBytes      int64
	MemoryCleanInterval time.Duration
	// NegativeCacheExpiration is how long not-found/denied results are cached.
	NegativeCacheExpiration time.Duration
	// BootstrapInterval is how often to refresh RDAP server lists from IANA.
	BootstrapInterval time.Duration
	// MCPLocalhostProtection enables DNS-rebinding protection on the /mcp
	// endpoint. Defaults to false for reverse proxy deployments.
	MCPLocalhostProtection bool
	// AuthClients is the list of accepted API clients (key + display name +
	// optional rate limit). Empty leaves the service open; non-empty enables
	// authentication on every endpoint except /health and /ready.
	AuthClients []AuthClient
	// BatchEnabled turns on the POST /batch bulk-query endpoint and the MCP
	// batch tool (default: false).
	BatchEnabled bool
	// BatchMaxItems caps how many queries one batch request may carry.
	BatchMaxItems int
)

// authClientKey is the context key under which the authenticated client is
// stored by the auth middleware, so handlers that charge more than one
// rate-limit token per request (batch) can reach the client's limiter.
type authClientKey struct{}

// WithAuthClient returns a copy of ctx carrying the authenticated client.
func WithAuthClient(ctx context.Context, client *AuthClient) context.Context {
	return context.WithValue(ctx, authClientKey{}, client)
}

// AuthClientFromContext returns the authenticated client stored in ctx, or
// nil on instances without authentication enabled.
func AuthClientFromContext(ctx context.Context) *AuthClient {
	client, _ := ctx.Value(authClientKey{}).(*AuthClient)
	return client
}

// AuthClient is the runtime form of one auth.keys entry: the secret itself
// plus the name used to label the caller in logs and metrics.
type AuthClient struct {
	Key  string
	Name string
	// RateLimit is the per-key budget in requests per minute; 0 = unlimited.
	RateLimit int
	// Limiter enforces RateLimit as a token bucket refilling at
	// RateLimit/60 tokens per second with a full minute's budget of burst,
	// so a client may spend its whole per-minute allowance at once. Nil
	// when RateLimit is 0.
	Limiter *rate.Limiter
}

// ChargeBatch charges a request for n queries the tokens it owes beyond the
// one withAuth already took, so a batch costs as much as the same queries
// sent one by one. It reports tooLarge when n exceeds the key's whole
// per-minute budget, which no wait would make room for, and otherwise a
// positive retryAfter when the budget is short right now.
//
// retryAfter covers all n tokens. The one withAuth took cannot be given
// back (rate.Reservation.Cancel restores nothing for a reservation that is
// already due), and the retry will be charged one again, so the wait for
// just the remaining n-1 would always leave the retry one token short.
func (c *AuthClient) ChargeBatch(now time.Time, n int) (retryAfter time.Duration, tooLarge bool) {
	if c == nil || c.Limiter == nil || n <= 1 {
		return 0, false
	}
	if n > c.Limiter.Burst() {
		return 0, true
	}
	// n-1 < burst, so the reservation is always granted; the question is
	// only how long it would have to wait.
	reservation := c.Limiter.ReserveN(now, n-1)
	delay := reservation.DelayFrom(now)
	if delay <= 0 {
		return 0, false
	}
	reservation.CancelAt(now)
	perToken := time.Duration(float64(time.Second) / float64(c.Limiter.Limit()))
	return delay + perToken, false
}

// UserAgent identifies this service to upstream registries and IANA, so an
// operator there can tell what is querying them and where to report a
// problem, instead of seeing Go's anonymous default.
func UserAgent() string {
	version := Version
	if version == "" {
		version = "dev"
	}
	return "whois/" + version + " (+https://github.com/KincaidYang/whois)"
}

// RequestTimeout bounds how long a single query may take, so a slow upstream
// WHOIS/RDAP server cannot hold a concurrency slot indefinitely. It must stay
// below the HTTP server's WriteTimeout (20s) so the handler returns first, and
// above the per-upstream dial/read timeout (10s) to allow one full upstream
// attempt. Shared by the HTTP handler and the MCP tool handler.
const RequestTimeout = 15 * time.Second

// initLogger sets up the global slog JSON handler with the given level string.
// Accepted values: "debug", "info", "warn", "error" (case-insensitive).
// Defaults to Info for any unrecognised value.
func initLogger(levelStr string) {
	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(utils.NewContextHandler(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: level,
	}))))
}

// redisOptions builds the Redis client options from the configuration, or
// returns nil when redis.addr is empty and Redis is not to be used.
func redisOptions(config *Config) *redis.Options {
	if config.Redis.Addr == "" {
		return nil
	}
	options := &redis.Options{
		Addr:            config.Redis.Addr,
		Password:        config.Redis.Password,
		DB:              config.Redis.DB,
		PoolSize:        10,
		MinIdleConns:    0,
		MaxRetries:      1,
		MinRetryBackoff: 8 * time.Millisecond,
		MaxRetryBackoff: 512 * time.Millisecond,
		DialTimeout:     2 * time.Second,
		ReadTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
		PoolTimeout:     2 * time.Second,
	}
	if config.Redis.TLS {
		options.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: config.Redis.TLSSkipVerify,
		}
	}
	return options
}

var loadOnce sync.Once

// Load reads the configuration file, applies environment overrides and
// initializes all package state (logger, Redis client, cache manager).
// It must be called once at startup before any other package is used;
// repeated calls are no-ops. On configuration errors it logs and exits.
func Load() {
	loadOnce.Do(load)
}

func load() {
	// Initialize version info from build info (Go 1.18+)
	initVersionInfo()

	// Read, override, default and validate the configuration. Any error is
	// fatal and reported before the configured logger exists, so it goes
	// through the default one.
	config, authClients, err := loadConfig()
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	// Set up structured logger as early as possible so all subsequent
	// init messages use the configured level and JSON format.
	initLogger(config.Log.Level)

	// Initialize the Redis client with custom options. An empty redis.addr
	// means Redis is deliberately not used: no client is created (RedisClient
	// stays nil) and the service runs on the in-memory cache alone.
	if options := redisOptions(&config); options != nil {
		RedisClient = redis.NewClient(options)

		// Suppress Redis client's internal error logging by setting a discard logger
		// The client will still work, but won't spam logs on connection failures
		redis.SetLogger(&discardLogger{})
	}

	// Set the cache expiration time
	CacheExpiration = time.Duration(config.Cache.Expiration) * time.Second

	// Set cache configuration
	RequireRedis = config.Cache.RequireRedis
	MemoryMaxSize = config.Cache.MemoryMaxSize
	MemoryMaxBytes = config.Cache.MemoryMaxBytes
	MemoryCleanInterval = time.Duration(config.Cache.MemoryCleanInterval) * time.Second
	NegativeCacheExpiration = time.Duration(config.Cache.NegativeExpiration) * time.Second

	// Initialize cache manager with fallback
	initializeCacheManager()

	// Set the port the server listens on
	Port = config.Server.Port

	// Set the number of concurrent requests
	RateLimit = config.Server.RateLimit
	ConcurrencyLimiter = make(chan struct{}, RateLimit)
	CacheOnlyLimiter = make(chan struct{}, RateLimit)
	UpstreamLimit = config.Server.UpstreamLimit
	UpstreamLimiter = make(chan struct{}, UpstreamLimit)
	MetricsAddr = config.Server.MetricsAddr

	// Set the proxy server. Suffixes are lowercased to match the lookup
	// side, which normalizes every queried resource to lowercase — an
	// uppercase suffix in the config would otherwise never match.
	ProxyServer = config.Proxy.Server
	ProxyUsername = config.Proxy.Username
	ProxyPassword = config.Proxy.Password
	ProxySuffixes = lowercaseAll(config.Proxy.Suffixes)

	// Set the bootstrap interval
	BootstrapInterval = time.Duration(config.Bootstrap.Interval) * time.Second

	// Set MCP endpoint options
	MCPLocalhostProtection = config.MCP.LocalhostProtection

	// Set batch endpoint options
	BatchEnabled = config.Batch.Enabled
	BatchMaxItems = config.Batch.MaxItems

	// Set API authentication clients (validated by loadConfig)
	AuthClients = authClients
	if len(AuthClients) > 0 {
		names := make([]string, len(AuthClients))
		for i, c := range AuthClients {
			names[i] = c.Name
		}
		slog.Info("API key authentication enabled", "clients", names)
		if MetricsAddr == "" {
			slog.Info("whois_client_requests_total is not served on the main port, where any key could read it; set server.metricsAddr to get it")
		}
	} else {
		// No keys configured: the instance answers queries from anyone who can
		// reach it. That is fine behind a trusted reverse proxy or on a private
		// network, but a publicly exposed open instance can be used as a free
		// WHOIS/RDAP proxy against upstream registries.
		if MCPLocalhostProtection {
			slog.Warn("no API key authentication configured: this instance accepts requests from anyone who can reach it; set auth.keys (with rateLimit) for public deployments")
		} else {
			// Without localhost protection the /mcp endpoint has no
			// DNS-rebinding guard, so a browser that can reach the address can
			// drive it — only safe behind a trusted proxy or on a private net.
			slog.Warn("no API key authentication configured and /mcp DNS-rebinding protection is off: this instance accepts requests from anyone who can reach it; set auth.keys (with rateLimit) for public deployments, or enable mcp.localhostProtection when not behind a trusted reverse proxy")
		}
	}
}

// loadConfig reads config.yaml (or config.json) from the working directory,
// applies WHOIS_* environment overrides and defaults, validates the result
// and builds the runtime auth clients from it. It performs no side effects
// beyond reading the file and the environment, so every configuration error
// refuses startup before Redis or the cache are touched, and each is testable.
func loadConfig() (Config, []AuthClient, error) {
	data, ext, err := readConfigFile()
	if err != nil {
		return Config{}, nil, fmt.Errorf("failed to open configuration file: %w", err)
	}
	config, err := parseConfig(data, ext)
	if err != nil {
		return Config{}, nil, err
	}
	if err := overrideConfigWithEnv(&config); err != nil {
		return Config{}, nil, err
	}
	// Apply default values for anything left unset, then reject values that
	// would otherwise fail far from their cause.
	applyDefaults(&config)
	if err := validateConfig(&config); err != nil {
		return Config{}, nil, err
	}
	authClients, err := normalizeAuthClients(config.Auth.Keys)
	if err != nil {
		return Config{}, nil, err
	}
	return config, authClients, nil
}

// normalizeAuthClients turns the configured auth.keys entries into runtime
// clients. Keys are trimmed and must be non-empty: a request with no
// credentials presents the empty key, so an accidental "" in auth.keys would
// turn authentication on while accepting every request. Names default to
// key1, key2, … by position; they end up in logs and Prometheus label values,
// so they are held to the same charset/length rule as request IDs. Duplicate
// keys or names are rejected — duplicate keys would make the matched client
// ambiguous, duplicate names would silently merge two callers' metrics.
func normalizeAuthClients(specs []AuthKeySpec) ([]AuthClient, error) {
	clients := make([]AuthClient, len(specs))
	seenKeys := make(map[string]bool, len(specs))
	seenNames := make(map[string]bool, len(specs))
	for i, spec := range specs {
		key := strings.TrimSpace(spec.Key)
		if key == "" {
			return nil, fmt.Errorf("auth.keys must not contain empty keys")
		}
		if seenKeys[key] {
			return nil, fmt.Errorf("auth.keys entry %d: duplicate key", i+1)
		}
		seenKeys[key] = true

		name := strings.TrimSpace(spec.Name)
		if name == "" {
			name = fmt.Sprintf("key%d", i+1)
		} else if !utils.IsValidRequestID(name) {
			return nil, fmt.Errorf("auth.keys entry %d: name %q must be 1-64 characters of [A-Za-z0-9._-]", i+1, spec.Name)
		}
		if seenNames[name] {
			return nil, fmt.Errorf("auth.keys entry %d: duplicate name %q", i+1, name)
		}
		seenNames[name] = true

		if spec.RateLimit < 0 {
			return nil, fmt.Errorf("auth.keys entry %d (%s): rateLimit must not be negative", i+1, name)
		}

		clients[i] = AuthClient{Key: key, Name: name, RateLimit: spec.RateLimit}
		if spec.RateLimit > 0 {
			clients[i].Limiter = rate.NewLimiter(rate.Limit(spec.RateLimit)/60, spec.RateLimit)
		}
	}
	return clients, nil
}

// applyDefaults sets default values for configuration left unset
func applyDefaults(config *Config) {
	// Default: cache successful results for one hour
	if config.Cache.Expiration == 0 {
		config.Cache.Expiration = 3600
	}

	// Default: 10000 entries max in memory cache
	if config.Cache.MemoryMaxSize == 0 {
		config.Cache.MemoryMaxSize = 10000
	}

	// Default: 256 MiB max total size in memory cache
	if config.Cache.MemoryMaxBytes == 0 {
		config.Cache.MemoryMaxBytes = 256 << 20
	}

	// Default: clean every 5 minutes (300 seconds)
	if config.Cache.MemoryCleanInterval == 0 {
		config.Cache.MemoryCleanInterval = 300
	}

	// Default: cache not-found/denied results for 60 seconds.
	// A negative value disables negative caching; only 0 (unset) gets the default.
	if config.Cache.NegativeExpiration == 0 {
		config.Cache.NegativeExpiration = 60
	}

	// Default port: 8043
	if config.Server.Port == 0 {
		config.Server.Port = 8043
	}

	// Default rate limit: 100 concurrent requests
	if config.Server.RateLimit == 0 {
		config.Server.RateLimit = 100
	}

	// Default upstream limit: as many concurrent upstream queries as
	// concurrent requests, which is what rateLimit alone used to imply.
	if config.Server.UpstreamLimit == 0 {
		config.Server.UpstreamLimit = config.Server.RateLimit
	}

	// Default batch size cap: 10 queries per request
	if config.Batch.MaxItems == 0 {
		config.Batch.MaxItems = 10
	}
}

// validateConfig rejects negative values in numeric settings after defaults
// are applied: each would otherwise fail far from its cause (a negative
// server.rateLimit panics creating the concurrency limiter, a negative
// cache.memoryCleanInterval panics the memory cache's cleanup ticker, a
// negative batch.maxItems rejects every batch request). cache.negativeExpiration
// is exempt: negative is its documented "disable" value.
//
// A configured proxy.server must be a usable proxy URL. An invalid one used
// to be dropped silently at first use, quietly sending traffic the operator
// meant to proxy over the direct route instead; failing startup keeps that
// traffic from ever leaking.
func validateConfig(config *Config) error {
	checks := []struct {
		name  string
		value int
	}{
		{"server.port", config.Server.Port},
		{"server.rateLimit", config.Server.RateLimit},
		{"server.upstreamLimit", config.Server.UpstreamLimit},
		{"cache.expiration", config.Cache.Expiration},
		{"cache.memoryMaxSize", config.Cache.MemoryMaxSize},
		{"cache.memoryCleanInterval", config.Cache.MemoryCleanInterval},
		{"bootstrap.interval", config.Bootstrap.Interval},
		{"batch.maxItems", config.Batch.MaxItems},
	}
	for _, c := range checks {
		if c.value < 0 {
			return fmt.Errorf("%s must not be negative (got %d)", c.name, c.value)
		}
	}
	// int64, so it's checked separately from the int-typed values above
	// rather than overflowing on a 32-bit build.
	if config.Cache.MemoryMaxBytes < 0 {
		return fmt.Errorf("cache.memoryMaxBytes must not be negative (got %d)", config.Cache.MemoryMaxBytes)
	}
	if config.Server.MetricsAddr != "" {
		if err := validateListenAddr(config.Server.MetricsAddr); err != nil {
			return fmt.Errorf("server.metricsAddr: %w", err)
		}
	}
	if config.Proxy.Server != "" {
		if err := validateProxyURL(config.Proxy.Server); err != nil {
			return fmt.Errorf("proxy.server: %w", err)
		}
		if config.Proxy.Password != "" && config.Proxy.Username == "" {
			slog.Warn("proxy.password is set without proxy.username; it is ignored and the proxy is used without credentials from these settings")
		}
	}
	if config.Cache.RequireRedis && config.Redis.Addr == "" {
		return fmt.Errorf("cache.requireRedis is true but redis.addr is empty (Redis disabled); set redis.addr or turn requireRedis off")
	}
	return nil
}

// lowercaseAll returns a copy of items with every entry lowercased.
func lowercaseAll(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = strings.ToLower(s)
	}
	return out
}

// httpProtocols is the protocol set for upstream HTTPS clients: HTTP/1.1
// and HTTP/2, negotiated per server.
func httpProtocols() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	return p
}

// MaxResponseHeaderBytes caps the header block of an upstream HTTP response.
// Go's default is 10 MiB, far more than the cap on the body; registries send
// about 1 KiB.
const MaxResponseHeaderBytes = 64 << 10 // 64 KiB

// http2Config turns on HTTP/2 health checks, which are off by default. All
// queries to a registry share one HTTP/2 connection, and a request timing out
// does not close it: if the peer vanished without closing the connection (a
// NAT entry expired, a route changed), every query to that registry would
// keep timing out until the kernel gave up on the socket, many minutes later.
// A connection silent for 15 seconds is pinged, and closed if the answer
// takes longer than 5.
func http2Config() *http.HTTP2Config {
	return &http.HTTP2Config{
		SendPingTimeout: 15 * time.Second,
		PingTimeout:     5 * time.Second,
	}
}

// validateListenAddr checks that s is a host:port listen address with a
// numeric port in 1–65535 (the host may be empty to listen on every
// interface). A typo here would otherwise only surface as a bind error, or
// as a random port with ":0".
func validateListenAddr(s string) error {
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("invalid listen address %q (want host:port, e.g. 127.0.0.1:9100): %w", s, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port in %q (want 1-65535)", s)
	}
	return nil
}

// validateProxyURL checks that s is an absolute URL with a host and a scheme
// http.Transport's Proxy function supports.
//
// Errors never include any part of the URL: it may carry credentials
// (user:password@), and the error ends up in the startup log. That goes for
// url.Parse's own message too: a password holding a "/", "?" or "#" ends the
// host part early, and the message then quotes the password as a bad port.
func validateProxyURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("invalid URL (special characters in the username or password must be percent-encoded, or set proxy.username and proxy.password instead)")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return errors.New("missing or unsupported scheme (use http, https, socks5 or socks5h)")
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	return nil
}

// initializeCacheManager sets up the cache: Redis primary with memory fallback,
// or memory alone when Redis is disabled (empty redis.addr).
func initializeCacheManager() {
	memoryCache := utils.NewMemoryCache(MemoryMaxSize, MemoryCleanInterval, MemoryMaxBytes)

	if RedisClient == nil {
		CacheManager = memoryCache
		slog.Info("Redis disabled (empty redis.addr), using in-memory cache only")
		slog.Info("cache configuration", "memory_max_entries", MemoryMaxSize, "memory_max_bytes", MemoryMaxBytes, "clean_interval", MemoryCleanInterval)
		return
	}

	// Create fallback cache that tries Redis first, then memory
	redisCache := utils.NewRedisCache(RedisClient)
	CacheManager = utils.NewFallbackCache(redisCache, memoryCache)

	// Log cache configuration
	if redisCache.IsHealthy() {
		slog.Info("Redis cache initialized")
	} else {
		slog.Warn("Redis unavailable, falling back to memory cache")
		if RequireRedis {
			slog.Error("Redis is required but unavailable; set cache.requireRedis to false to allow fallback")
			os.Exit(1)
		}
	}

	slog.Info("cache configuration", "memory_max_entries", MemoryMaxSize, "memory_max_bytes", MemoryMaxBytes, "clean_interval", MemoryCleanInterval)
}

// readConfigFile reads config.yaml (or config.json) and returns the raw bytes
// together with the file extension that selects the parser.
func readConfigFile() ([]byte, string, error) {
	for _, name := range []string{"config.yaml", "config.yml", "config.json"} {
		data, err := os.ReadFile(name)
		if err == nil {
			return data, strings.ToLower(filepath.Ext(name)), nil
		}
		if !os.IsNotExist(err) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("no config.yaml or config.json found in the working directory")
}

// legacyKeys maps configuration keys from the pre-v0.9 layout (lowercased)
// to their new dotted location, used to build migration error messages.
var legacyKeys = map[string]string{
	// old top-level keys, now grouped
	"cacheexpiration":   "cache.expiration",
	"port":              "server.port",
	"ratelimit":         "server.rateLimit",
	"proxyserver":       "proxy.server",
	"proxyusername":     "proxy.username",
	"proxypassword":     "proxy.password",
	"proxysuffixes":     "proxy.suffixes",
	"loglevel":          "log.level",
	"bootstrapinterval": "bootstrap.interval",
	// old nested keys whose spelling changed (the old YAML tags were
	// all-lowercase; the new ones are camelCase)
	"redis.tlsskipverify":           "redis.tlsSkipVerify",
	"cache.requireredis":            "cache.requireRedis",
	"cache.memorymaxsize":           "cache.memoryMaxSize",
	"cache.memorymaxbytes":          "cache.memoryMaxBytes",
	"cache.memorycleaninterval":     "cache.memoryCleanInterval",
	"cache.negativecacheexpiration": "cache.negativeExpiration",
	"mcp.localhostprotection":       "mcp.localhostProtection",
}

// groupKeys are the only keys allowed at the top level of the configuration.
var groupKeys = map[string]bool{
	"server": true, "log": true, "cache": true, "redis": true,
	"proxy": true, "bootstrap": true, "mcp": true, "auth": true,
	"batch": true,
}

// detectLegacyKeys returns an error describing every pre-v0.9 key found in
// the raw configuration, so users get one complete migration list instead of
// a bare "unknown field" decode error.
func detectLegacyKeys(raw map[string]any) error {
	var found []string
	appendLegacy := func(key string) {
		if newKey, ok := legacyKeys[strings.ToLower(key)]; ok {
			found = append(found, fmt.Sprintf("%q is now %q", key, newKey))
		}
	}
	for key, value := range raw {
		if !groupKeys[strings.ToLower(key)] {
			appendLegacy(key)
			continue
		}
		nested, ok := value.(map[string]any)
		if !ok {
			continue
		}
		for nestedKey := range nested {
			// Exact match only: the legacy nested keys are all-lowercase
			// forms of the new camelCase keys, so a case-insensitive match
			// would flag the new spelling too.
			if newKey, ok := legacyKeys[strings.ToLower(key)+"."+nestedKey]; ok {
				found = append(found, fmt.Sprintf("%q is now %q", key+"."+nestedKey, newKey))
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	sort.Strings(found)
	return fmt.Errorf("configuration uses the pre-v0.9 layout; please migrate: %s (see CHANGELOG.md for the full mapping)",
		strings.Join(found, "; "))
}

// parseConfig decodes the configuration, rejecting unknown fields and
// pre-v0.9 keys with a migration hint. ext is ".yaml", ".yml" or ".json".
func parseConfig(data []byte, ext string) (Config, error) {
	var config Config

	// First pass: decode generically to detect legacy keys with a helpful
	// message before the strict decode rejects them as unknown fields.
	raw := map[string]any{}
	switch ext {
	case ".yaml", ".yml":
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return config, fmt.Errorf("failed to decode YAML configuration: %w", err)
		}
	case ".json":
		if err := json.Unmarshal(data, &raw); err != nil {
			return config, fmt.Errorf("failed to decode JSON configuration: %w", err)
		}
	default:
		return config, fmt.Errorf("unsupported configuration file format: %s", ext)
	}
	if err := detectLegacyKeys(raw); err != nil {
		return config, err
	}
	if err := checkAuthSection(raw); err != nil {
		return config, err
	}

	// Second pass: strict decode, so typos and unknown keys fail loudly
	// instead of being silently ignored.
	switch ext {
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&config); err != nil {
			return config, fmt.Errorf("failed to decode YAML configuration: %w", err)
		}
		// Only the first document is ever read, so settings in a second one
		// (after "---") would be dropped without a word — auth.keys among
		// them, leaving the service open. Empty documents, such as a
		// trailing "---", are harmless and allowed.
		for {
			var next any
			err := decoder.Decode(&next)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return config, fmt.Errorf("failed to decode YAML configuration: %w", err)
			}
			if next != nil {
				return config, errors.New("failed to decode YAML configuration: the file holds more than one YAML document; put every setting in a single document")
			}
		}
	case ".json":
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&config); err != nil {
			return config, fmt.Errorf("failed to decode JSON configuration: %w", err)
		}
	}
	return config, nil
}

// checkAuthSection checks the shape of the auth section before the strict
// decode, whose errors quote the offending field name or value: with a
// misplaced key that is the key itself, and the error goes to the startup log.
// The errors here only say where the problem is.
//
// It also rejects null entries in auth.keys, such as "keys: [null]" or a list
// item left blank ("- " with nothing after it). The decoder drops them, so a
// list meant to hold a key would decode as empty and the service would start
// without authentication.
//
// Names are compared case-insensitively because encoding/json matches them
// that way; in YAML the strict decode still rejects a wrong case.
func checkAuthSection(raw map[string]any) error {
	for name, section := range raw {
		if !strings.EqualFold(name, "auth") || section == nil {
			continue
		}
		auth, ok := section.(map[string]any)
		if !ok {
			return errors.New("auth must be a section holding keys")
		}
		for name, value := range auth {
			if !strings.EqualFold(name, "keys") {
				return errors.New("unknown field in auth; the only setting there is auth.keys")
			}
			if value == nil {
				continue
			}
			keys, ok := value.([]any)
			if !ok {
				return errors.New("auth.keys must be a list")
			}
			for i, entry := range keys {
				if err := checkAuthKeyEntry(entry); err != nil {
					return fmt.Errorf("auth.keys[%d] %w", i, err)
				}
			}
		}
	}
	return nil
}

// checkAuthKeyEntry checks one entry of auth.keys for checkAuthSection.
func checkAuthKeyEntry(entry any) error {
	switch entry := entry.(type) {
	case nil:
		return errors.New("is empty; remove the entry or give it a key")
	case []any:
		return errors.New("is a list; it must be a key or {key, name, rateLimit}")
	case map[string]any:
		for name, value := range entry {
			switch strings.ToLower(name) {
			case "key", "name":
				switch value.(type) {
				case []any, map[string]any:
					return fmt.Errorf("has a %s that is not a string", strings.ToLower(name))
				}
			case "ratelimit":
				switch value.(type) {
				case nil, int, int64, uint64, float64:
				default:
					return errors.New("has a rateLimit that is not a number")
				}
			default:
				return errUnknownAuthField
			}
		}
	}
	return nil
}

// errUnknownAuthField leaves the field's name out, see checkAuthSection.
var errUnknownAuthField = errors.New("has an unknown field; the fields are key, name and rateLimit")

// parseBoolEnv interprets a boolean environment variable. "true"/"1" mean true
// and "false"/"0" mean false (case-insensitive, surrounding whitespace ignored).
// Any other value keeps the current setting and is logged, so a typo like "True"
// (now accepted) — or "yes"/"on" (rejected) — can't silently flip a
// security-relevant flag such as redis.tls off.
func parseBoolEnv(name, val string, current bool) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1":
		return true
	case "false", "0":
		return false
	default:
		slog.Warn("ignoring unrecognized boolean env var; keeping current value",
			"env", name, "value", val, "current", current)
		return current
	}
}

// parseIntEnv interprets an integer environment variable (surrounding
// whitespace ignored). A value that doesn't parse keeps the current setting
// and is logged, like parseBoolEnv, instead of being dropped without a word:
// a typo such as WHOIS_PORT=80a used to leave the service on the config
// file's port with nothing in the logs to explain why.
func parseIntEnv(name, val string, current int) int {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		slog.Warn("ignoring non-integer env var; keeping current value",
			"env", name, "value", val, "current", current)
		return current
	}
	return n
}

// parseInt64Env is parseIntEnv for int64 settings.
func parseInt64Env(name, val string, current int64) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		slog.Warn("ignoring non-integer env var; keeping current value",
			"env", name, "value", val, "current", current)
		return current
	}
	return n
}

// overrideConfigWithEnv applies WHOIS_* environment overrides to config. It
// fails only for a value that cannot be applied safely: WHOIS_AUTH_KEYS set
// to something that yields no key at all (whitespace, stray commas) would
// otherwise replace the configured keys with an empty list and silently turn
// authentication off.
func overrideConfigWithEnv(config *Config) error {
	// Override Redis configuration. WHOIS_REDIS_ADDR distinguishes "set to
	// empty" from "unset": an explicitly empty value disables Redis (memory-only
	// mode), which is otherwise unreachable in deployments whose baked-in config
	// file carries a non-empty address (the shipped Docker image does).
	if redisAddr, ok := os.LookupEnv("WHOIS_REDIS_ADDR"); ok {
		config.Redis.Addr = redisAddr
	}
	if redisPassword := os.Getenv("WHOIS_REDIS_PASSWORD"); redisPassword != "" {
		config.Redis.Password = redisPassword
	}
	if redisDB := os.Getenv("WHOIS_REDIS_DB"); redisDB != "" {
		config.Redis.DB = parseIntEnv("WHOIS_REDIS_DB", redisDB, config.Redis.DB)
	}
	if redisTLS := os.Getenv("WHOIS_REDIS_TLS"); redisTLS != "" {
		config.Redis.TLS = parseBoolEnv("WHOIS_REDIS_TLS", redisTLS, config.Redis.TLS)
	}
	if redisTLSSkipVerify := os.Getenv("WHOIS_REDIS_TLS_SKIP_VERIFY"); redisTLSSkipVerify != "" {
		config.Redis.TLSSkipVerify = parseBoolEnv("WHOIS_REDIS_TLS_SKIP_VERIFY", redisTLSSkipVerify, config.Redis.TLSSkipVerify)
	}

	// Override cache configuration
	if cacheExpiration := os.Getenv("WHOIS_CACHE_EXPIRATION"); cacheExpiration != "" {
		config.Cache.Expiration = parseIntEnv("WHOIS_CACHE_EXPIRATION", cacheExpiration, config.Cache.Expiration)
	}
	if requireRedis := os.Getenv("WHOIS_REQUIRE_REDIS"); requireRedis != "" {
		config.Cache.RequireRedis = parseBoolEnv("WHOIS_REQUIRE_REDIS", requireRedis, config.Cache.RequireRedis)
	}
	if memoryMaxSize := os.Getenv("WHOIS_MEMORY_MAX_SIZE"); memoryMaxSize != "" {
		config.Cache.MemoryMaxSize = parseIntEnv("WHOIS_MEMORY_MAX_SIZE", memoryMaxSize, config.Cache.MemoryMaxSize)
	}
	if memoryMaxBytes := os.Getenv("WHOIS_MEMORY_MAX_BYTES"); memoryMaxBytes != "" {
		config.Cache.MemoryMaxBytes = parseInt64Env("WHOIS_MEMORY_MAX_BYTES", memoryMaxBytes, config.Cache.MemoryMaxBytes)
	}
	if memoryCleanInterval := os.Getenv("WHOIS_MEMORY_CLEAN_INTERVAL"); memoryCleanInterval != "" {
		config.Cache.MemoryCleanInterval = parseIntEnv("WHOIS_MEMORY_CLEAN_INTERVAL", memoryCleanInterval, config.Cache.MemoryCleanInterval)
	}
	if negativeCacheExpiration := os.Getenv("WHOIS_NEGATIVE_CACHE_EXPIRATION"); negativeCacheExpiration != "" {
		config.Cache.NegativeExpiration = parseIntEnv("WHOIS_NEGATIVE_CACHE_EXPIRATION", negativeCacheExpiration, config.Cache.NegativeExpiration)
	}

	// Override server configuration
	if port := os.Getenv("WHOIS_PORT"); port != "" {
		config.Server.Port = parseIntEnv("WHOIS_PORT", port, config.Server.Port)
	}
	if rateLimit := os.Getenv("WHOIS_RATE_LIMIT"); rateLimit != "" {
		config.Server.RateLimit = parseIntEnv("WHOIS_RATE_LIMIT", rateLimit, config.Server.RateLimit)
	}
	if upstreamLimit := os.Getenv("WHOIS_UPSTREAM_LIMIT"); upstreamLimit != "" {
		config.Server.UpstreamLimit = parseIntEnv("WHOIS_UPSTREAM_LIMIT", upstreamLimit, config.Server.UpstreamLimit)
	}
	if metricsAddr := strings.TrimSpace(os.Getenv("WHOIS_METRICS_ADDR")); metricsAddr != "" {
		config.Server.MetricsAddr = metricsAddr
	}

	// Override bootstrap configuration
	if bootstrapInterval := os.Getenv("WHOIS_BOOTSTRAP_INTERVAL"); bootstrapInterval != "" {
		config.Bootstrap.Interval = parseIntEnv("WHOIS_BOOTSTRAP_INTERVAL", bootstrapInterval, config.Bootstrap.Interval)
	}

	// Override proxy configuration
	if proxyServer := os.Getenv("WHOIS_PROXY_SERVER"); proxyServer != "" {
		config.Proxy.Server = proxyServer
	}
	if proxyUsername := os.Getenv("WHOIS_PROXY_USERNAME"); proxyUsername != "" {
		config.Proxy.Username = proxyUsername
	}
	if proxyPassword := os.Getenv("WHOIS_PROXY_PASSWORD"); proxyPassword != "" {
		config.Proxy.Password = proxyPassword
	}
	if proxySuffixes := os.Getenv("WHOIS_PROXY_SUFFIXES"); proxySuffixes != "" {
		suffixes := []string{}
		for s := range strings.SplitSeq(proxySuffixes, ",") {
			if s = strings.TrimSpace(s); s != "" {
				suffixes = append(suffixes, s)
			}
		}
		config.Proxy.Suffixes = suffixes
	}

	// Override batch configuration
	if batchEnabled := os.Getenv("WHOIS_BATCH_ENABLED"); batchEnabled != "" {
		config.Batch.Enabled = parseBoolEnv("WHOIS_BATCH_ENABLED", batchEnabled, config.Batch.Enabled)
	}
	if batchMaxItems := os.Getenv("WHOIS_BATCH_MAX_ITEMS"); batchMaxItems != "" {
		config.Batch.MaxItems = parseIntEnv("WHOIS_BATCH_MAX_ITEMS", batchMaxItems, config.Batch.MaxItems)
	}

	if logLevel := os.Getenv("WHOIS_LOG_LEVEL"); logLevel != "" {
		config.Log.Level = logLevel
	}
	if mcpProtection := os.Getenv("WHOIS_MCP_LOCALHOST_PROTECTION"); mcpProtection != "" {
		config.MCP.LocalhostProtection = parseBoolEnv("WHOIS_MCP_LOCALHOST_PROTECTION", mcpProtection, config.MCP.LocalhostProtection)
	}

	// Override API authentication keys (comma-separated bare keys; the
	// name/rateLimit object form is config-file only)
	if authKeys := os.Getenv("WHOIS_AUTH_KEYS"); authKeys != "" {
		keys := []AuthKeySpec{}
		for key := range strings.SplitSeq(authKeys, ",") {
			if key = strings.TrimSpace(key); key != "" {
				keys = append(keys, AuthKeySpec{Key: key})
			}
		}
		if len(keys) == 0 {
			// The value itself is deliberately not echoed: it is a secret slot.
			return fmt.Errorf("WHOIS_AUTH_KEYS is set but contains no key (only whitespace or commas); unset it to use auth.keys from the configuration file")
		}
		config.Auth.Keys = keys
	}
	return nil
}

// buildVersion and buildCommit are set at link time (-ldflags -X) by builds
// that cannot stamp VCS information themselves: the Docker image is built in
// golang:alpine, which has no git, so its build info carries no version and
// the image would otherwise report "dev". When set they take precedence over
// the build info.
var (
	buildVersion string
	buildCommit  string
)

// initVersionInfo reads version information from Go build info
// This works automatically with `go build` (Go 1.18+)
func initVersionInfo() {
	defer applyLinkedVersion()

	Version = "dev"
	BuildTime = "unknown"
	GitCommit = "unknown"

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}

	// Get module version
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = info.Main.Version
	}

	// Get VCS info from build settings
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if len(setting.Value) >= 7 {
				GitCommit = setting.Value[:7] // short commit hash
			} else {
				GitCommit = setting.Value
			}
		case "vcs.time":
			BuildTime = setting.Value
		case "vcs.modified":
			if setting.Value == "true" {
				GitCommit += "-dirty"
			}
		}
	}
}

// applyLinkedVersion overrides the build-info version and commit with the
// values linked in by the build, when there are any.
func applyLinkedVersion() {
	if buildVersion != "" {
		Version = buildVersion
	}
	if buildCommit != "" {
		GitCommit = buildCommit
		if len(GitCommit) > 7 {
			GitCommit = GitCommit[:7] // short commit hash
		}
	}
}
