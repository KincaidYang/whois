package handlers

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"

	"github.com/KincaidYang/whois/internal/metrics"
	"github.com/KincaidYang/whois/internal/utils"
)

// Values of the reason label on metrics.UpstreamErrorsTotal.
const (
	reasonRateLimited = "rate_limited" // the registry answered HTTP 429, or .cn's WHOIS notice of the same
	reasonDenied      = "denied"       // the registry answered HTTP 403
	reasonTimeout     = "timeout"      // no complete answer in time
	reasonConnect     = "connect"      // DNS, TCP, TLS or proxy failure, or a broken connection
	reasonBadResponse = "bad_response" // an answer that is not usable: another status, or unreadable data
)

// upstreamErrorReason maps the error of an upstream query to its reason
// label. It returns "" when the registry did its job: no error, or a
// not-found answer.
func upstreamErrorReason(err error) string {
	var (
		netErr net.Error
		urlErr *url.Error
	)
	switch {
	case err == nil, errors.Is(err, utils.ErrResourceNotFound), errors.Is(err, utils.ErrDomainNotFound):
		return ""
	case errors.Is(err, utils.ErrUpstreamRateLimited):
		return reasonRateLimited
	case errors.Is(err, utils.ErrQueryDenied):
		return reasonDenied
	// Before the connect case: a timeout is a net.Error as well.
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return reasonTimeout
	case errors.As(err, &netErr), errors.As(err, &urlErr), errors.Is(err, io.ErrUnexpectedEOF):
		return reasonConnect
	default:
		return reasonBadResponse
	}
}

// recordUpstreamError counts and logs a failed upstream query. The query
// functions call it once per query, inside the flight, so the callers sharing
// a query do not multiply it, and cached results never reach it. server is
// the registry's address from the server tables (an RDAP base URL or a WHOIS
// host); it goes to the log only, never to the client.
func recordUpstreamError(ctx context.Context, protocol, tld, server string, err error) {
	reason := upstreamErrorReason(err)
	if reason == "" {
		return
	}
	metrics.UpstreamErrorsTotal.WithLabelValues(protocol, tld, reason).Inc()

	// A denial is the registry's policy for that name (reserved or restricted
	// names, usually), not a fault to look into.
	level := slog.LevelWarn
	if reason == reasonDenied {
		level = slog.LevelDebug
	}
	slog.Log(ctx, level, "upstream query failed",
		"protocol", protocol, "tld", tld, "server", serverHost(server), "reason", reason, "err", utils.LoggedError(err))
}

// serverHost reduces an RDAP base URL to its host; a WHOIS server, which is
// already a bare host, is returned as is.
func serverHost(server string) string {
	if u, err := url.Parse(server); err == nil && u.Host != "" {
		return u.Host
	}
	return server
}
