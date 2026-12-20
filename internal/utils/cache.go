package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// CacheResult represents the result of a cache operation
type CacheResult struct {
	Data  string
	Found bool
	// ExpiresAt is when this entry stops being valid, when the backend knows
	// it (both MemoryCache and RedisCache do). Zero means unknown, in which
	// case callers should treat the entry as if it just started its full TTL.
	ExpiresAt time.Time
}

// GetFromCache attempts to retrieve data from cache (uses unified cache manager)
func GetFromCache(ctx context.Context, cache Cache, key string) (CacheResult, error) {
	return cache.Get(ctx, key)
}

// SetToCache stores data in cache with expiration (uses unified cache manager)
// DeleteFromCache removes key from cache, if the cache supports deletes (all
// of this service's do). A failure is logged, not returned: the callers drop
// an entry that has become wrong, and can do nothing more if that fails.
func DeleteFromCache(ctx context.Context, cache Cache, key string) {
	del, ok := cache.(deleter)
	if !ok {
		return
	}
	if err := del.Del(ctx, key); err != nil {
		slog.WarnContext(ctx, "cache delete error", "key", key, "err", err)
	}
}

func SetToCache(ctx context.Context, cache Cache, key string, data any, expiration time.Duration) error {
	var dataStr string

	switch v := data.(type) {
	case string:
		dataStr = v
	default:
		// Marshal to JSON for non-string data
		resultBytes, err := json.Marshal(data)
		if err != nil {
			return fmt.Errorf("failed to marshal data for caching: %w", err)
		}
		dataStr = string(resultBytes)
	}

	return cache.Set(ctx, key, dataStr, expiration)
}

// HandleCacheResponse writes cached data to HTTP response
func HandleCacheResponse(w http.ResponseWriter, data string, contentType string) {
	if contentType == "" {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = fmt.Fprint(w, data)
}
