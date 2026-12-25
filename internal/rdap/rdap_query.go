package rdap

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KincaidYang/whois/internal/config"
	"github.com/KincaidYang/whois/internal/metrics"
	"github.com/KincaidYang/whois/internal/netguard"
	"github.com/KincaidYang/whois/internal/serverlist"
	"github.com/KincaidYang/whois/internal/utils"
)

// maxResponseSize caps how much we read from an RDAP server to guard against
// a misbehaving or malicious server exhausting memory.
// The largest replies seen are around 20 KiB; see the WHOIS limit of the same
// name for why the cap is not far above that.
const maxResponseSize = 256 << 10 // 256 KiB

// proxyClient is a pre-built HTTP client for proxied RDAP requests.
// Built once on first use (after config.Load has run) to enable connection
// pool reuse across requests.
var proxyClient *http.Client

// proxySuffixSet is a set built from config.ProxySuffixes for O(1) lookup.
var proxySuffixSet map[string]struct{}

// proxyOnce defers proxy setup until the first query, because the config
// package no longer initializes itself in init(); proxy settings only exist
// once config.Load has been called.
var proxyOnce sync.Once

func initProxy() {
	if config.ProxyServer != "" {
		// config.Load validated the URL at startup (an invalid proxy.server
		// fails the process rather than silently sending traffic direct), so
		// the error branch here is purely defensive.
		proxyURL, err := url.Parse(config.ProxyServer)
		if err == nil {
			proxyURL.User = proxyUserinfo(proxyURL.User, config.ProxyUsername, config.ProxyPassword)
			// The dialer is not guarded here: it connects to the proxy, which
			// may well sit on a private network, and the proxy resolves the
			// target itself. Redirects still get the scheme and literal-IP
			// checks.
			proxyClient = &http.Client{
				Timeout: config.HttpClient.Timeout,
				Transport: &http.Transport{
					Proxy:               http.ProxyURL(proxyURL),
					DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
					TLSHandshakeTimeout: config.TLSHandshakeTimeout,
					MaxIdleConns:        100,
					MaxIdleConnsPerHost: 10,
					IdleConnTimeout:     90 * time.Second,

					MaxResponseHeaderBytes: config.MaxResponseHeaderBytes,
				},
				CheckRedirect: netguard.CheckRedirect,
			}
		}
	}

	proxySuffixSet = make(map[string]struct{}, len(config.ProxySuffixes))
	for _, s := range config.ProxySuffixes {
		proxySuffixSet[s] = struct{}{}
	}
}

// proxyUserinfo returns the credentials to put on the proxy URL. A configured
// username wins over any userinfo embedded in proxy.server; it is sent with
// the password, or on its own when no password is set — some proxies take a
// token as the username with an empty password. Without a username the
// URL's own userinfo (possibly none) is kept; a password alone has no
// username to go with and is ignored (config.Load warns about it).
func proxyUserinfo(embedded *url.Userinfo, username, password string) *url.Userinfo {
	switch {
	case username == "":
		return embedded
	case password == "":
		return url.User(username)
	default:
		return url.UserPassword(username, password)
	}
}

// getHTTPClient returns an HTTP client with appropriate proxy settings.
// Returns the pre-built proxyClient for proxied TLDs, or config.HttpClient
// otherwise. IP and ASN queries have no TLD and pass "": they are proxied
// only by the catch-all "all" entry.
func getHTTPClient(tld string) *http.Client {
	proxyOnce.Do(initProxy)
	if proxyClient != nil {
		_, matchTLD := proxySuffixSet[tld]
		_, matchAll := proxySuffixSet["all"]
		if (tld != "" && matchTLD) || matchAll {
			return proxyClient
		}
	}
	return config.HttpClient
}

// maxRetryAfter caps the delay passed on from a registry's Retry-After, so a
// misconfigured or hostile server cannot tell clients to stay away for days.
const maxRetryAfter = time.Hour

// retryAfter parses a Retry-After header value — a number of seconds or an
// HTTP date (RFC 9110 section 10.2.3) — into a delay from now, capped at
// maxRetryAfter. It returns 0 when the header is absent, malformed or not in
// the future.
func retryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	var delay time.Duration
	// delay-seconds is digits only: ParseUint takes no sign, so "-9223372037"
	// (which times time.Second overflows to a long positive delay) and "+30"
	// are malformed, as they are for RFC 9110.
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		if seconds > uint64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		delay = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(value); err == nil {
		delay = at.Sub(now)
	}
	return min(max(delay, 0), maxRetryAfter)
}

// doRDAPRequest performs the common RDAP HTTP request logic
func doRDAPRequest(ctx context.Context, client *http.Client, url string) (result string, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", config.UserAgent())

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		// Read one byte past the limit so an oversized response is detected and
		// rejected rather than silently truncated.
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
		if err != nil {
			return "", err
		}
		if len(body) > maxResponseSize {
			return "", fmt.Errorf("RDAP response from %s exceeds %d bytes", url, maxResponseSize)
		}
		return string(body), nil
	case http.StatusNotFound:
		return "", utils.ErrResourceNotFound
	case http.StatusForbidden:
		return "", utils.ErrQueryDenied
	case http.StatusTooManyRequests:
		return "", &utils.UpstreamRateLimitedError{RetryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
	default:
		return "", fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}

// RDAPQuery function is used to query the RDAP information for a given domain.
func RDAPQuery(ctx context.Context, domain, tld string) (string, error) {
	rdapServer, ok := serverlist.LookupRdapServer(tld)
	if !ok {
		return "", fmt.Errorf("no RDAP server known for TLD: %s", tld)
	}

	slog.DebugContext(ctx, "querying RDAP", "type", "domain", "query", domain, "tld", tld, "server", rdapServer)

	start := time.Now()
	defer func() {
		metrics.UpstreamDuration.WithLabelValues("rdap", tld).Observe(time.Since(start).Seconds())
	}()
	client := getHTTPClient(tld)
	// PathEscape is defence in depth: entry-point validation already rejects
	// URL metacharacters, but the query value must never rewrite the URL path.
	return doRDAPRequest(ctx, client, rdapServer+"domain/"+url.PathEscape(domain))
}

// RDAPQueryIP queries the RDAP information for a given IP address.
// serverURL is obtained by the caller via serverlist.LookupIPKey.
func RDAPQueryIP(ctx context.Context, ip, serverURL string) (string, error) {
	if serverURL == "" {
		return "", fmt.Errorf("no RDAP server known for IP: %s", ip)
	}
	slog.DebugContext(ctx, "querying RDAP", "type", "ip", "query", ip, "server", serverURL)
	start := time.Now()
	defer func() {
		metrics.UpstreamDuration.WithLabelValues("rdap", "_ip").Observe(time.Since(start).Seconds())
	}()
	// CIDR input ("192.0.2.0/24") maps to the RFC 9082 ip/<prefix>/<length>
	// form, so the slash must survive as a path separator: escape each
	// segment individually.
	segments := strings.Split(ip, "/")
	for i := range segments {
		segments[i] = url.PathEscape(segments[i])
	}
	return doRDAPRequest(ctx, getHTTPClient(""), serverURL+"ip/"+strings.Join(segments, "/"))
}

// RDAPQueryASN queries the RDAP information for a given ASN.
// serverURL is obtained by the caller via serverlist.LookupASNKey.
func RDAPQueryASN(ctx context.Context, as, serverURL string) (string, error) {
	if serverURL == "" {
		return "", fmt.Errorf("no RDAP server known for ASN: %s", as)
	}
	slog.DebugContext(ctx, "querying RDAP", "type", "asn", "query", as, "server", serverURL)
	start := time.Now()
	defer func() {
		metrics.UpstreamDuration.WithLabelValues("rdap", "_asn").Observe(time.Since(start).Seconds())
	}()
	return doRDAPRequest(ctx, getHTTPClient(""), serverURL+"autnum/"+url.PathEscape(as))
}
