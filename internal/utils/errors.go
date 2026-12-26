package utils

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors shared across packages.
// Use errors.Is() to compare against these.
var (
	// ErrResourceNotFound is returned when a queried resource does not exist.
	ErrResourceNotFound = errors.New("resource not found")
	// ErrQueryDenied is returned when the registry denies the query.
	ErrQueryDenied = errors.New("the registry denied the query")
	// ErrDomainNotFound is returned when WHOIS data cannot be found or parsed.
	ErrDomainNotFound = errors.New("domain not found")
	// ErrUpstreamBusy is returned when a query's deadline passed while it was
	// still waiting for an upstream permit (server.upstreamLimit).
	ErrUpstreamBusy = errors.New("too many concurrent upstream queries")
	// ErrTooManyRequests is returned when a request that got no concurrency
	// slot (server.rateLimit) turns out to need an upstream query.
	ErrTooManyRequests = errors.New("too many concurrent requests")
	// ErrUpstreamRateLimited is matched by every UpstreamRateLimitedError.
	ErrUpstreamRateLimited = errors.New("the registry is rate limiting queries")
)

// UpstreamRateLimitedError is returned when the upstream registry answered
// HTTP 429, or a WHOIS notice a parser knows to mean the same: it is
// throttling this instance's address. RetryAfter is the delay
// the registry asked for, or 0 when it gave none.
type UpstreamRateLimitedError struct {
	RetryAfter time.Duration
}

func (e *UpstreamRateLimitedError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("%v (retry after %s)", ErrUpstreamRateLimited, e.RetryAfter)
	}
	return ErrUpstreamRateLimited.Error()
}

// Is makes errors.Is(err, ErrUpstreamRateLimited) match.
func (e *UpstreamRateLimitedError) Is(target error) bool {
	return target == ErrUpstreamRateLimited
}

// maxLoggedError bounds an error message in the log, in bytes.
const maxLoggedError = 512

// LoggedError returns err's message for the log, cut to maxLoggedError bytes.
// The error of an upstream query can quote what the upstream sent (a redirect
// target, a malformed status line), whose length the upstream chooses.
func LoggedError(err error) string {
	msg := err.Error()
	if len(msg) <= maxLoggedError {
		return msg
	}
	return strings.ToValidUTF8(msg[:maxLoggedError], "") + "… (truncated)"
}
