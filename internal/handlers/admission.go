package handlers

import (
	"context"

	"github.com/KincaidYang/whois/internal/config"
)

type admissionKey struct{}

type admission int

const (
	admittedWithSlot  admission = iota + 1 // holds a server.rateLimit slot
	admittedCacheOnly                      // may answer from the cache only
)

// Admit takes a concurrency slot for a request and returns the context to
// serve it under. When every slot is taken the request may still run, but only
// answer from the cache: whatever would need an upstream query is refused with
// 429. That way slow registries filling the slots don't also block cached
// answers. Those are cheap but not free, so there are only as many places for
// them as there are slots; when these are taken too, ok is false and the
// request must be refused.
//
// release must be called once the response has been written, so that a client
// reading slowly keeps its place occupied. A context that has already been
// admitted (an MCP tool call, whose HTTP request was) keeps its admission.
func Admit(ctx context.Context) (_ context.Context, release func(), ok bool) {
	if ctx.Value(admissionKey{}) != nil {
		return ctx, func() {}, true
	}
	slots, cacheOnly := config.ConcurrencyLimiter, config.CacheOnlyLimiter
	select {
	case slots <- struct{}{}:
		return context.WithValue(ctx, admissionKey{}, admittedWithSlot), func() { <-slots }, true
	default:
	}
	select {
	case cacheOnly <- struct{}{}:
		return WithoutUpstream(ctx), func() { <-cacheOnly }, true
	default:
		return ctx, func() {}, false
	}
}

// HasSlot reports whether Admit gave ctx a concurrency slot.
func HasSlot(ctx context.Context) bool {
	return ctx.Value(admissionKey{}) == admittedWithSlot
}

// WithoutUpstream returns a context under which the query handlers answer from
// the cache or not at all.
func WithoutUpstream(ctx context.Context) context.Context {
	return context.WithValue(ctx, admissionKey{}, admittedCacheOnly)
}
