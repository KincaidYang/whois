package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
	"golang.org/x/time/rate"
)

const validYAML = `
server:
  port: 9999
  rateLimit: 7
log:
  level: "debug"
cache:
  expiration: 1234
  negativeExpiration: 30
  requireRedis: true
  memoryMaxSize: 50
  memoryCleanInterval: 60
redis:
  addr: "redis.example:6379"
  password: "secret"
  db: 2
  tls: true
  tlsSkipVerify: true
proxy:
  server: "http://proxy.example:8080"
  username: "u"
  password: "p"
  suffixes: ["cn", "jp"]
bootstrap:
  interval: 3600
auth:
  keys: ["key-one", "key-two"]
mcp:
  localhostProtection: true
`

func TestParseConfigYAML(t *testing.T) {
	cfg, err := parseConfig([]byte(validYAML), ".yaml")
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.Server.Port != 9999 || cfg.Server.RateLimit != 7 {
		t.Errorf("server: %+v", cfg.Server)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("log.level: %q", cfg.Log.Level)
	}
	if cfg.Cache.Expiration != 1234 || cfg.Cache.NegativeExpiration != 30 ||
		!cfg.Cache.RequireRedis || cfg.Cache.MemoryMaxSize != 50 || cfg.Cache.MemoryCleanInterval != 60 {
		t.Errorf("cache: %+v", cfg.Cache)
	}
	if cfg.Redis.Addr != "redis.example:6379" || !cfg.Redis.TLS || !cfg.Redis.TLSSkipVerify || cfg.Redis.DB != 2 {
		t.Errorf("redis: %+v", cfg.Redis)
	}
	if cfg.Proxy.Server != "http://proxy.example:8080" || len(cfg.Proxy.Suffixes) != 2 {
		t.Errorf("proxy: %+v", cfg.Proxy)
	}
	if cfg.Bootstrap.Interval != 3600 {
		t.Errorf("bootstrap.interval: %d", cfg.Bootstrap.Interval)
	}
	if !cfg.MCP.LocalhostProtection {
		t.Errorf("mcp.localhostProtection: false")
	}
	if len(cfg.Auth.Keys) != 2 || cfg.Auth.Keys[0].Key != "key-one" {
		t.Errorf("auth.keys: %+v", cfg.Auth.Keys)
	}
}

func TestParseConfigAuthKeyObjects(t *testing.T) {
	cfg, err := parseConfig([]byte(`
auth:
  keys:
    - "bare-secret"
    - key: "named-secret"
      name: "ci"
      rateLimit: 120
`), ".yaml")
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if len(cfg.Auth.Keys) != 2 {
		t.Fatalf("auth.keys: %+v", cfg.Auth.Keys)
	}
	if cfg.Auth.Keys[0] != (AuthKeySpec{Key: "bare-secret"}) {
		t.Errorf("bare entry: %+v", cfg.Auth.Keys[0])
	}
	if cfg.Auth.Keys[1] != (AuthKeySpec{Key: "named-secret", Name: "ci", RateLimit: 120}) {
		t.Errorf("object entry: %+v", cfg.Auth.Keys[1])
	}
}

func TestParseConfigAuthKeyObjectUnknownField(t *testing.T) {
	_, err := parseConfig([]byte("auth:\n  keys:\n    - key: \"k\"\n      limit: 5\n"), ".yaml")
	if err == nil || !strings.Contains(err.Error(), "auth.keys[0] has an unknown field") {
		t.Errorf("expected unknown-field error, got %v", err)
	}
}

func TestParseConfigAuthKeyObjectsJSON(t *testing.T) {
	cfg, err := parseConfig([]byte(`{"auth": {"keys": ["bare", {"key": "k2", "name": "ci", "rateLimit": 60}]}}`), ".json")
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.Auth.Keys[0].Key != "bare" || cfg.Auth.Keys[1] != (AuthKeySpec{Key: "k2", Name: "ci", RateLimit: 60}) {
		t.Errorf("auth.keys from json: %+v", cfg.Auth.Keys)
	}

	if _, err := parseConfig([]byte(`{"auth": {"keys": [{"key": "k", "limit": 5}]}}`), ".json"); err == nil {
		t.Error("expected unknown-field error for json object entry")
	}
}

func TestNormalizeAuthClients(t *testing.T) {
	clients, err := normalizeAuthClients([]AuthKeySpec{
		{Key: " padded "},
		{Key: "plain", Name: "ci", RateLimit: 60},
	})
	if err != nil {
		t.Fatalf("normalizeAuthClients: %v", err)
	}
	if clients[0] != (AuthClient{Key: "padded", Name: "key1"}) {
		t.Errorf("auto-named client: %+v", clients[0])
	}
	if clients[1].Key != "plain" || clients[1].Name != "ci" || clients[1].RateLimit != 60 {
		t.Errorf("named client: %+v", clients[1])
	}
	if clients[0].Limiter != nil {
		t.Error("unlimited client should have no limiter")
	}
	if l := clients[1].Limiter; l == nil || l.Limit() != 1 || l.Burst() != 60 {
		t.Errorf("limited client: limiter %+v, want rate 1/s burst 60", clients[1].Limiter)
	}

	for name, bad := range map[string][]AuthKeySpec{
		"empty key":          {{Key: ""}},
		"blank key":          {{Key: "   "}},
		"empty among ok":     {{Key: "ok"}, {Key: ""}},
		"duplicate key":      {{Key: "same"}, {Key: "same"}},
		"duplicate name":     {{Key: "a", Name: "ci"}, {Key: "b", Name: "ci"}},
		"name with space":    {{Key: "a", Name: "my ci"}},
		"negative rateLimit": {{Key: "a", RateLimit: -1}},
	} {
		if _, err := normalizeAuthClients(bad); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}

	if clients, err := normalizeAuthClients(nil); err != nil || len(clients) != 0 {
		t.Errorf("nil specs: got %+v, %v", clients, err)
	}
}

func TestEnvOverrideAuthKeys(t *testing.T) {
	t.Setenv("WHOIS_AUTH_KEYS", "k1, k2 ,,k3")
	var cfg Config
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Auth.Keys) != 3 || cfg.Auth.Keys[0].Key != "k1" || cfg.Auth.Keys[1].Key != "k2" || cfg.Auth.Keys[2].Key != "k3" {
		t.Errorf("auth.keys from env: %+v", cfg.Auth.Keys)
	}
}

// A WHOIS_AUTH_KEYS value that yields no key must fail rather than replace
// the configured keys with an empty list, which would turn auth off.
func TestEnvOverrideAuthKeysWithoutKeyFails(t *testing.T) {
	for _, val := range []string{" ", ",", " , ,, "} {
		t.Run(strconv.Quote(val), func(t *testing.T) {
			t.Setenv("WHOIS_AUTH_KEYS", val)
			var cfg Config
			cfg.Auth.Keys = []AuthKeySpec{{Key: "from-file"}}
			if err := overrideConfigWithEnv(&cfg); err == nil {
				t.Fatal("expected an error for a WHOIS_AUTH_KEYS value with no key")
			}
			if len(cfg.Auth.Keys) != 1 || cfg.Auth.Keys[0].Key != "from-file" {
				t.Errorf("configured keys must be left untouched, got %+v", cfg.Auth.Keys)
			}
		})
	}

	// An empty value still means "not set": the file's keys stay in effect.
	t.Setenv("WHOIS_AUTH_KEYS", "")
	var cfg Config
	cfg.Auth.Keys = []AuthKeySpec{{Key: "from-file"}}
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatalf("empty WHOIS_AUTH_KEYS: %v", err)
	}
	if len(cfg.Auth.Keys) != 1 {
		t.Errorf("empty WHOIS_AUTH_KEYS must not touch auth.keys, got %+v", cfg.Auth.Keys)
	}
}

func TestEnvOverrideProxySuffixes(t *testing.T) {
	t.Setenv("WHOIS_PROXY_SUFFIXES", "com, net ,,org")
	var cfg Config
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []string{"com", "net", "org"}
	if len(cfg.Proxy.Suffixes) != len(want) {
		t.Fatalf("proxy.suffixes from env: %+v, want %+v", cfg.Proxy.Suffixes, want)
	}
	for i, s := range want {
		if cfg.Proxy.Suffixes[i] != s {
			t.Errorf("proxy.suffixes[%d]: got %q, want %q", i, cfg.Proxy.Suffixes[i], s)
		}
	}
}

func TestEnvOverrideBootstrapInterval(t *testing.T) {
	t.Setenv("WHOIS_BOOTSTRAP_INTERVAL", "3600")
	var cfg Config
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Bootstrap.Interval != 3600 {
		t.Errorf("bootstrap.interval from env: %d, want 3600", cfg.Bootstrap.Interval)
	}

	t.Setenv("WHOIS_BOOTSTRAP_INTERVAL", "not-a-number")
	cfg = Config{}
	cfg.Bootstrap.Interval = 86400
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Bootstrap.Interval != 86400 {
		t.Errorf("invalid env should keep existing value: %d, want 86400", cfg.Bootstrap.Interval)
	}
}

func TestEnvOverrideBoolValues(t *testing.T) {
	// Recognized true/false values (including mixed case) apply.
	for _, tc := range []struct {
		val  string
		want bool
	}{{"true", true}, {"True", true}, {"1", true}, {"false", false}, {"0", false}, {" TRUE ", true}} {
		t.Setenv("WHOIS_REDIS_TLS", tc.val)
		cfg := Config{}
		if err := overrideConfigWithEnv(&cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Redis.TLS != tc.want {
			t.Errorf("WHOIS_REDIS_TLS=%q: got %v, want %v", tc.val, cfg.Redis.TLS, tc.want)
		}
	}

	// An unrecognized value must not silently flip a flag that is already on.
	t.Setenv("WHOIS_REDIS_TLS", "yes")
	cfg := Config{}
	cfg.Redis.TLS = true
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Redis.TLS {
		t.Error("unrecognized WHOIS_REDIS_TLS=yes must keep the existing true value, not force false")
	}
}

func TestParseConfigJSON(t *testing.T) {
	cfg, err := parseConfig([]byte(`{"server": {"port": 8080}, "log": {"level": "warn"}}`), ".json")
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.Server.Port != 8080 || cfg.Log.Level != "warn" {
		t.Errorf("got %+v", cfg)
	}
}

func TestParseConfigLegacyTopLevelKeys(t *testing.T) {
	legacy := `
redis:
  addr: "127.0.0.1:6379"
cacheexpiration: 3600
port: 8043
ratelimit: 60
loglevel: "info"
`
	_, err := parseConfig([]byte(legacy), ".yaml")
	if err == nil {
		t.Fatal("expected migration error for legacy keys")
	}
	for _, hint := range []string{"pre-v0.9", `"cacheexpiration" is now "cache.expiration"`, `"port" is now "server.port"`, `"ratelimit" is now "server.rateLimit"`, `"loglevel" is now "log.level"`} {
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("error %q missing hint %q", err, hint)
		}
	}
}

func TestParseConfigLegacyNestedKeys(t *testing.T) {
	legacy := `
redis:
  addr: "127.0.0.1:6379"
  tlsskipverify: true
cache:
  requireredis: true
  negativecacheexpiration: 60
mcp:
  localhostprotection: true
`
	_, err := parseConfig([]byte(legacy), ".yaml")
	if err == nil {
		t.Fatal("expected migration error for legacy nested keys")
	}
	for _, hint := range []string{`"redis.tlsskipverify" is now "redis.tlsSkipVerify"`, `"cache.requireredis" is now "cache.requireRedis"`, `"cache.negativecacheexpiration" is now "cache.negativeExpiration"`, `"mcp.localhostprotection" is now "mcp.localhostProtection"`} {
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("error %q missing hint %q", err, hint)
		}
	}
}

func TestParseConfigLegacyJSONKeys(t *testing.T) {
	// The legacy JSON layout used camelCase top-level keys; the migration
	// check matches them case-insensitively.
	_, err := parseConfig([]byte(`{"cacheExpiration": 3600, "logLevel": "info"}`), ".json")
	if err == nil || !strings.Contains(err.Error(), `"cacheExpiration" is now "cache.expiration"`) {
		t.Errorf("expected migration error, got %v", err)
	}
}

func TestParseConfigUnknownKey(t *testing.T) {
	_, err := parseConfig([]byte("server:\n  prot: 8043\n"), ".yaml")
	if err == nil {
		t.Fatal("expected error for unknown key (typo)")
	}
}

func TestParseConfigUnsupportedExt(t *testing.T) {
	if _, err := parseConfig([]byte("x"), ".toml"); err == nil {
		t.Fatal("expected error for unsupported extension")
	}
}

func TestValidateConfigNegativeValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"server.port", func(c *Config) { c.Server.Port = -1 }},
		{"server.rateLimit", func(c *Config) { c.Server.RateLimit = -1 }},
		{"cache.expiration", func(c *Config) { c.Cache.Expiration = -1 }},
		{"cache.memoryMaxSize", func(c *Config) { c.Cache.MemoryMaxSize = -1 }},
		{"cache.memoryCleanInterval", func(c *Config) { c.Cache.MemoryCleanInterval = -1 }},
		{"bootstrap.interval", func(c *Config) { c.Bootstrap.Interval = -1 }},
		{"batch.maxItems", func(c *Config) { c.Batch.MaxItems = -1 }},
	}
	for _, tc := range cases {
		var cfg Config
		applyDefaults(&cfg)
		tc.mutate(&cfg)
		err := validateConfig(&cfg)
		if err == nil {
			t.Errorf("%s: expected error for negative value", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s: error %q does not name the offending key", tc.name, err)
		}
	}
}

func TestValidateConfigDefaultsPass(t *testing.T) {
	var cfg Config
	applyDefaults(&cfg)
	if err := validateConfig(&cfg); err != nil {
		t.Errorf("defaults must validate: %v", err)
	}

	// The documented "disable" value for negative caching must stay accepted.
	cfg.Cache.NegativeExpiration = -1
	if err := validateConfig(&cfg); err != nil {
		t.Errorf("negative cache.negativeExpiration must stay valid: %v", err)
	}
}

func TestApplyDefaults(t *testing.T) {
	var cfg Config
	applyDefaults(&cfg)
	if cfg.Server.Port != 8043 || cfg.Server.RateLimit != 100 {
		t.Errorf("server defaults: %+v", cfg.Server)
	}
	if cfg.Cache.Expiration != 3600 || cfg.Cache.NegativeExpiration != 60 ||
		cfg.Cache.MemoryMaxSize != 10000 || cfg.Cache.MemoryCleanInterval != 300 {
		t.Errorf("cache defaults: %+v", cfg.Cache)
	}

	// A negative value disables negative caching and must survive defaulting.
	cfg.Cache.NegativeExpiration = -1
	applyDefaults(&cfg)
	if cfg.Cache.NegativeExpiration != -1 {
		t.Errorf("negative NegativeExpiration overwritten: %d", cfg.Cache.NegativeExpiration)
	}
}

// TestValidateConfigProxyServer verifies an unusable proxy.server fails
// validation (it used to be dropped silently at first use, sending traffic
// meant for the proxy over the direct route), while valid URLs and the
// empty default pass.
func TestValidateConfigProxyServer(t *testing.T) {
	valid := []string{
		"",
		"http://proxy.example:8080",
		"https://proxy.example",
		"socks5://127.0.0.1:1080",
		"socks5h://proxy.example:1080",
	}
	for _, server := range valid {
		var cfg Config
		applyDefaults(&cfg)
		cfg.Proxy.Server = server
		if err := validateConfig(&cfg); err != nil {
			t.Errorf("proxy.server %q: unexpected error: %v", server, err)
		}
	}

	invalid := []string{
		"://missing-scheme",
		"proxy.example:8080",       // scheme-less: parses as scheme "proxy.example"
		"ftp://proxy.example:2121", // unsupported scheme
		"http://",                  // missing host
	}
	for _, server := range invalid {
		var cfg Config
		applyDefaults(&cfg)
		cfg.Proxy.Server = server
		err := validateConfig(&cfg)
		if err == nil {
			t.Errorf("proxy.server %q: expected error", server)
			continue
		}
		if !strings.Contains(err.Error(), "proxy.server") {
			t.Errorf("proxy.server %q: error %q does not name the offending key", server, err)
		}
	}
}

// TestProxySuffixesLowercased verifies configured suffixes are normalized to
// lowercase: the lookup side lowercases every queried resource, so an
// uppercase suffix would never match.
func TestProxySuffixesLowercased(t *testing.T) {
	got := lowercaseAll([]string{"COM", "Org", "jp"})
	want := []string{"com", "org", "jp"}
	for i, s := range got {
		if s != want[i] {
			t.Errorf("suffix %d = %q, want %q", i, s, want[i])
		}
	}
}

func TestValidateConfigMetricsAddr(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1:9100", ":9100", "[::1]:9100", "metrics.internal:9100"} {
		var cfg Config
		applyDefaults(&cfg)
		cfg.Server.MetricsAddr = addr
		if err := validateConfig(&cfg); err != nil {
			t.Errorf("server.metricsAddr %q: unexpected error: %v", addr, err)
		}
	}
	for _, addr := range []string{"9100", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http", "::1:9100"} {
		var cfg Config
		applyDefaults(&cfg)
		cfg.Server.MetricsAddr = addr
		err := validateConfig(&cfg)
		if err == nil {
			t.Errorf("server.metricsAddr %q: expected error", addr)
			continue
		}
		if !strings.Contains(err.Error(), "server.metricsAddr") {
			t.Errorf("server.metricsAddr %q: error %q does not name the offending key", addr, err)
		}
	}
}

func TestEnvOverrideMetricsAddr(t *testing.T) {
	t.Setenv("WHOIS_METRICS_ADDR", " 127.0.0.1:9100 ")
	var cfg Config
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.MetricsAddr != "127.0.0.1:9100" {
		t.Errorf("server.metricsAddr from env: %q", cfg.Server.MetricsAddr)
	}

	// An empty value means "not set", like the other WHOIS_* variables.
	t.Setenv("WHOIS_METRICS_ADDR", "")
	cfg = Config{}
	cfg.Server.MetricsAddr = "10.0.0.5:9100"
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.MetricsAddr != "10.0.0.5:9100" {
		t.Errorf("empty WHOIS_METRICS_ADDR must keep the file value, got %q", cfg.Server.MetricsAddr)
	}
}

// captureLogs routes slog output to a buffer for the rest of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return &buf
}

// An integer env var that doesn't parse keeps the current value and says so,
// instead of being dropped silently; a valid one (whitespace allowed) applies.
func TestEnvOverrideIntegers(t *testing.T) {
	logs := captureLogs(t)
	t.Setenv("WHOIS_PORT", "80a")
	t.Setenv("WHOIS_RATE_LIMIT", " 25 ")
	t.Setenv("WHOIS_MEMORY_MAX_BYTES", "lots")
	t.Setenv("WHOIS_NEGATIVE_CACHE_EXPIRATION", "-1")
	t.Setenv("WHOIS_BATCH_MAX_ITEMS", " 2 ")

	var cfg Config
	cfg.Server.Port = 8043
	cfg.Server.RateLimit = 100
	cfg.Cache.MemoryMaxBytes = 1 << 20
	cfg.Cache.NegativeExpiration = 60
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}

	if cfg.Server.Port != 8043 {
		t.Errorf("invalid WHOIS_PORT must keep the current port, got %d", cfg.Server.Port)
	}
	if cfg.Server.RateLimit != 25 {
		t.Errorf("WHOIS_RATE_LIMIT: got %d, want 25", cfg.Server.RateLimit)
	}
	if cfg.Cache.MemoryMaxBytes != 1<<20 {
		t.Errorf("invalid WHOIS_MEMORY_MAX_BYTES must keep the current value, got %d", cfg.Cache.MemoryMaxBytes)
	}
	if cfg.Cache.NegativeExpiration != -1 {
		t.Errorf("WHOIS_NEGATIVE_CACHE_EXPIRATION: got %d, want -1", cfg.Cache.NegativeExpiration)
	}
	if cfg.Batch.MaxItems != 2 {
		t.Errorf("WHOIS_BATCH_MAX_ITEMS: got %d, want 2", cfg.Batch.MaxItems)
	}
	out := logs.String()
	for _, env := range []string{"WHOIS_PORT", "WHOIS_MEMORY_MAX_BYTES"} {
		if !strings.Contains(out, "env="+env) {
			t.Errorf("expected a warning naming %s, logs:\n%s", env, out)
		}
	}
	if strings.Contains(out, "env=WHOIS_RATE_LIMIT") {
		t.Errorf("a valid value must not be warned about, logs:\n%s", out)
	}
}

// A proxy password without a username can't be used; validation says so
// rather than dropping it silently.
func TestValidateWarnsProxyPasswordWithoutUsername(t *testing.T) {
	logs := captureLogs(t)
	var cfg Config
	applyDefaults(&cfg)
	cfg.Proxy.Server = "http://proxy.example:3128"
	cfg.Proxy.Password = "secret"
	if err := validateConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "proxy.password is set without proxy.username") {
		t.Errorf("expected a warning, logs:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "secret") {
		t.Error("the warning must not log the password")
	}
}

// The shared upstream client negotiates HTTP/2 with servers that offer it,
// despite its custom DialContext (which alone would limit it to HTTP/1.1),
// and keeps HTTP/1.1 for servers that don't.
func TestHttpClientNegotiatesHTTP2(t *testing.T) {
	for _, serverH2 := range []bool{true, false} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.EnableHTTP2 = serverH2
		srv.StartTLS()

		tr := HttpClient.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.NextProtos = nil          // let Protocols decide what to offer
		tr.DialContext = (&net.Dialer{}).DialContext // loopback; netguard would refuse it
		client := &http.Client{Transport: tr}

		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("server h2=%v: %v", serverH2, err)
		}
		_ = resp.Body.Close()
		want := "HTTP/1.1"
		if serverH2 {
			want = "HTTP/2.0"
		}
		if resp.Proto != want {
			t.Errorf("server h2=%v: negotiated %s, want %s", serverH2, resp.Proto, want)
		}
		srv.Close()
	}
}

// TestHttpClientDropsDeadHTTP2Connection verifies the upstream client stops
// using an HTTP/2 connection whose peer went silent: a proxy in front of the
// server keeps the first connection open but stops forwarding, and a later
// query must get through on a new one. The client's own settings are used,
// with the timeouts shortened.
func TestHttpClientDropsDeadHTTP2Connection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	var stalled atomic.Bool // the first connection forwards nothing any more
	var dials atomic.Int32
	tr := HttpClient.Transport.(*http.Transport).Clone()
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || tr.HTTP2.PingTimeout <= 0 {
		t.Fatalf("HTTP/2 health checks are off: %+v", tr.HTTP2)
	}
	tr.HTTP2.SendPingTimeout, tr.HTTP2.PingTimeout = 50*time.Millisecond, 50*time.Millisecond
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.TLSClientConfig.NextProtos = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil || dials.Add(1) > 1 {
			return c, err
		}
		return &stallingConn{Conn: c, stalled: &stalled}, nil
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 200 * time.Millisecond}

	get := func() error {
		resp, err := client.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatalf("first query: %v", err)
	}
	stalled.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for get() != nil {
		if time.Now().After(deadline) {
			t.Fatal("queries kept using the dead connection")
		}
	}
	if n := dials.Load(); n < 2 {
		t.Errorf("dials = %d, want a second connection", n)
	}
}

// stallingConn swallows writes once stalled is set, like a peer that is gone
// without having closed the connection: the client hears nothing back.
type stallingConn struct {
	net.Conn
	stalled *atomic.Bool
}

func (c *stallingConn) Write(b []byte) (int, error) {
	if c.stalled.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// TestEnvOverrideBatchMaxItemsInvalid verifies WHOIS_BATCH_MAX_ITEMS is
// handled like the other integer variables: an invalid value keeps the current
// setting and is logged instead of being dropped without a word.
func TestEnvOverrideBatchMaxItemsInvalid(t *testing.T) {
	logs := captureLogs(t)
	t.Setenv("WHOIS_BATCH_MAX_ITEMS", "ten")
	var cfg Config
	cfg.Batch.MaxItems = 10
	if err := overrideConfigWithEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Batch.MaxItems != 10 {
		t.Errorf("invalid WHOIS_BATCH_MAX_ITEMS must keep the current value, got %d", cfg.Batch.MaxItems)
	}
	if !strings.Contains(logs.String(), "env=WHOIS_BATCH_MAX_ITEMS") {
		t.Errorf("expected a warning naming WHOIS_BATCH_MAX_ITEMS, logs:\n%s", logs.String())
	}
}

// TestParseConfigRejectsEmptyAuthKeyEntries covers auth.keys lists whose
// entries are null: the decoder drops them, so without this check the list
// decodes as empty and the service starts without authentication.
func TestParseConfigRejectsEmptyAuthKeyEntries(t *testing.T) {
	for name, tc := range map[string]struct{ data, ext string }{
		"yaml null":          {"auth:\n  keys: [null]\n", ".yaml"},
		"yaml blank item":    {"auth:\n  keys:\n    -\n", ".yaml"},
		"yaml blank between": {"auth:\n  keys:\n    - \"k1-secret\"\n    -\n", ".yaml"},
		"json null":          {`{"auth": {"keys": [null]}}`, ".json"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseConfig([]byte(tc.data), tc.ext)
			if err == nil || !strings.Contains(err.Error(), "auth.keys[") {
				t.Fatalf("expected an auth.keys error, got %v", err)
			}
		})
	}

	// An explicitly empty list still means "no authentication".
	for _, data := range []string{"auth:\n  keys: []\n", "auth:\n  keys:\n"} {
		cfg, err := parseConfig([]byte(data), ".yaml")
		if err != nil || len(cfg.Auth.Keys) != 0 {
			t.Errorf("%q: got keys=%v err=%v, want an empty list", data, cfg.Auth.Keys, err)
		}
	}
}

// TestParseConfigRejectsSecondYAMLDocument verifies settings in a second YAML
// document are refused rather than ignored: only the first is read, so an
// auth section placed after "---" would leave the service open.
func TestParseConfigRejectsSecondYAMLDocument(t *testing.T) {
	_, err := parseConfig([]byte("server:\n  port: 8043\n---\nauth:\n  keys: [\"k1-secret\"]\n"), ".yaml")
	if err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
		t.Fatalf("expected a multiple-document error, got %v", err)
	}

	for name, data := range map[string]string{
		"leading separator":  "---\nserver:\n  port: 8043\n",
		"trailing separator": "server:\n  port: 8043\n---\n",
		"document end":       "server:\n  port: 8043\n...\n",
		"comment only after": "server:\n  port: 8043\n---\n# nothing here\n",
	} {
		cfg, err := parseConfig([]byte(data), ".yaml")
		if err != nil || cfg.Server.Port != 8043 {
			t.Errorf("%s: got port=%d err=%v", name, cfg.Server.Port, err)
		}
	}
}

// TestValidateProxyURLHidesCredentials verifies a rejected proxy.server never
// appears in the error, which goes to the startup log: the URL may carry a
// username and password.
func TestValidateProxyURLHidesCredentials(t *testing.T) {
	for _, server := range []string{
		"ftp://alice:s3cr3t-pw@proxy.example:2121",
		"http://alice:s3cr3t-pw@proxy.example:notaport",
		"http://alice:s3cr3t-pw@[::1",
		"http://alice:s3cr3t-pw@",
	} {
		var cfg Config
		applyDefaults(&cfg)
		cfg.Proxy.Server = server
		err := validateConfig(&cfg)
		if err == nil {
			t.Errorf("%q: expected an error", server)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, "s3cr3t-pw") || strings.Contains(msg, "alice") {
			t.Errorf("error leaks proxy credentials: %s", msg)
		}
	}
}

// TestHttpClientTLSHandshakeTimeout verifies the upstream client bounds the
// TLS handshake; without it a server that never answers the ClientHello holds
// the connection after the request has timed out.
func TestHttpClientTLSHandshakeTimeout(t *testing.T) {
	tr, ok := HttpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("HttpClient.Transport is %T, want *http.Transport", HttpClient.Transport)
	}
	if tr.TLSHandshakeTimeout != TLSHandshakeTimeout || TLSHandshakeTimeout <= 0 {
		t.Errorf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, TLSHandshakeTimeout)
	}
}

// TestRedisOptions verifies the Redis client settings derived from the
// configuration: none without an address, the configured credentials, and
// TLS (at least 1.2) only when enabled.
func TestRedisOptions(t *testing.T) {
	var cfg Config
	if opts := redisOptions(&cfg); opts != nil {
		t.Fatalf("empty redis.addr: got options %+v, want nil (Redis disabled)", opts)
	}

	cfg.Redis.Addr = "redis:6379"
	cfg.Redis.Password = "secret"
	cfg.Redis.DB = 2
	opts := redisOptions(&cfg)
	if opts == nil || opts.Addr != "redis:6379" || opts.Password != "secret" || opts.DB != 2 {
		t.Fatalf("got %+v, want the configured address, password and DB", opts)
	}
	if opts.TLSConfig != nil {
		t.Error("TLS configured although redis.tls is off")
	}
	if opts.DialTimeout <= 0 || opts.ReadTimeout <= 0 || opts.WriteTimeout <= 0 || opts.PoolTimeout <= 0 {
		t.Errorf("every Redis timeout must be bounded, got %+v", opts)
	}

	cfg.Redis.TLS = true
	cfg.Redis.TLSSkipVerify = true
	opts = redisOptions(&cfg)
	if opts.TLSConfig == nil || opts.TLSConfig.MinVersion != tls.VersionTLS12 || !opts.TLSConfig.InsecureSkipVerify {
		t.Errorf("redis.tls with tlsSkipVerify: got %+v", opts.TLSConfig)
	}
}

// TestChargeBatchRetryAfterSucceeds replays a client that follows
// Retry-After: with 1 of 2 tokens left, a batch of 2 is refused, and the
// retry at exactly the advertised time must go through. The withAuth token
// is charged again on every attempt and can't be refunded, so a Retry-After
// covering only the remaining n-1 tokens kept the client refused forever.
func TestChargeBatchRetryAfterSucceeds(t *testing.T) {
	client := &AuthClient{Name: "k", RateLimit: 2, Limiter: rate.NewLimiter(rate.Limit(2)/60, 2)}
	now := time.Unix(1_800_000_000, 0)
	client.Limiter.AllowN(now, 1) // one token left

	// What withAuth does, then the batch charge.
	attempt := func(at time.Time) (time.Duration, bool) {
		if r := client.Limiter.ReserveN(at, 1); r.DelayFrom(at) > 0 {
			r.CancelAt(at)
			t.Fatalf("withAuth itself was refused at %v", at)
		}
		return client.ChargeBatch(at, 2)
	}

	retryAfter, tooLarge := attempt(now)
	if tooLarge || retryAfter <= 0 {
		t.Fatalf("first attempt: retryAfter=%v tooLarge=%v, want a positive retryAfter", retryAfter, tooLarge)
	}
	if retryAfter != 60*time.Second {
		t.Errorf("retryAfter = %v, want 60s (two tokens at 30s each)", retryAfter)
	}
	if again, _ := attempt(now.Add(retryAfter)); again != 0 {
		t.Errorf("retry at the advertised time refused again (retryAfter %v)", again)
	}
}

// TestChargeBatchTooLarge verifies a batch larger than the whole per-minute
// budget is reported as never fitting, while one exactly at the budget fits
// a full bucket.
func TestChargeBatchTooLarge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	newClient := func() *AuthClient {
		return &AuthClient{Name: "k", RateLimit: 2, Limiter: rate.NewLimiter(rate.Limit(2)/60, 2)}
	}

	// Batch of 3 on a 2/min key: N-1 = 2 fits the burst, but N never does.
	c := newClient()
	c.Limiter.AllowN(now, 1) // withAuth's token
	if _, tooLarge := c.ChargeBatch(now, 3); !tooLarge {
		t.Error("batch of 3 on a 2/min key: want tooLarge")
	}

	c = newClient()
	c.Limiter.AllowN(now, 1)
	if retryAfter, tooLarge := c.ChargeBatch(now, 2); tooLarge || retryAfter != 0 {
		t.Errorf("batch of 2 on a full 2/min key: retryAfter=%v tooLarge=%v, want it charged", retryAfter, tooLarge)
	}

	var unlimited *AuthClient
	if retryAfter, tooLarge := unlimited.ChargeBatch(now, 50); tooLarge || retryAfter != 0 {
		t.Error("no client: want no charge")
	}
}

// TestConfigErrorsKeepSecretsOut verifies a misplaced key or a malformed proxy
// URL is refused without quoting it: these errors go to the startup log.
func TestConfigErrorsKeepSecretsOut(t *testing.T) {
	const secret = "s3cr3tvalue"
	for name, tc := range map[string]struct{ data, ext string }{
		"key as field name":      {"auth:\n  keys:\n    - s3cr3tvalue: x\n", ".yaml"},
		"key under auth":         {"auth:\n  s3cr3tvalue: x\n", ".yaml"},
		"keys as a string":       {"auth:\n  keys: s3cr3tvalue\n", ".yaml"},
		"auth as a string":       {"auth: s3cr3tvalue\n", ".yaml"},
		"key as rateLimit":       {"auth:\n  keys:\n    - {key: a, rateLimit: s3cr3tvalue}\n", ".yaml"},
		"key as a list":          {"auth:\n  keys:\n    - [s3cr3tvalue]\n", ".yaml"},
		"key holding a list":     {"auth:\n  keys:\n    - key: [s3cr3tvalue]\n", ".yaml"},
		"json field name":        {`{"auth": {"keys": [{"s3cr3tvalue": 1}]}}`, ".json"},
		"json, other case":       {`{"Auth": {"Keys": [{"s3cr3tvalue": 1}]}}`, ".json"},
		"json key under auth":    {`{"auth": {"s3cr3tvalue": 1}}`, ".json"},
		"json key as rate limit": {`{"auth": {"keys": [{"key": "a", "rateLimit": "s3cr3tvalue"}]}}`, ".json"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseConfig([]byte(tc.data), tc.ext)
			if err == nil {
				t.Fatal("expected an error")
			}
			// The YAML decoder cuts a quoted value short, so look for its start.
			if strings.Contains(err.Error(), secret[:5]) {
				t.Errorf("error quotes the secret: %v", err)
			}
			if !strings.Contains(err.Error(), "auth") {
				t.Errorf("error does not say where the problem is: %v", err)
			}
		})
	}

	var spec AuthKeySpec
	if err := yaml.Unmarshal([]byte("s3cr3tvalue: x"), &spec); err == nil || strings.Contains(err.Error(), secret[:5]) {
		t.Errorf("AuthKeySpec: got %v, want an error without the field name", err)
	}

	for _, proxy := range []string{
		"http://user:s3cr3tvalue#x@proxy.example:8080",
		"http://user:s3cr3tvalue/x@proxy.example:8080",
		"http://user:s3cr3tvalue?x@proxy.example:8080",
		"s3cr3tvalue:x@proxy.example:8080",
	} {
		if err := validateProxyURL(proxy); err == nil || strings.Contains(err.Error(), secret[:5]) {
			t.Errorf("%s: got %v, want an error without the credentials", proxy, err)
		}
	}
}

// TestParseConfigAuthKeyForms verifies the shape check lets through what the
// decoder accepts.
func TestParseConfigAuthKeyForms(t *testing.T) {
	for _, tc := range []struct{ data, ext string }{
		{"auth:\n  keys: [12345678, abc, {key: k, name: n, rateLimit: 5}, {key: k2, rateLimit: null}]\n", ".yaml"},
		{`{"auth": {"keys": ["12345678", "abc", {"key": "k", "name": "n", "rateLimit": 5}, {"KEY": "k2"}]}}`, ".json"},
		{"auth:\n", ".yaml"},
	} {
		if _, err := parseConfig([]byte(tc.data), tc.ext); err != nil {
			t.Errorf("%s: %v", tc.data, err)
		}
	}
}
