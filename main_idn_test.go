package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/KincaidYang/whois/internal/serverlist"
)

// TestIDNSpellingsShareCacheEntry checks that equivalent spellings of one
// IDN (precomposed ü, u with a combining diaeresis, uppercase, full-width
// letters, an ideographic full stop) are one query: the first goes upstream
// as its canonical A-label, the others are cache hits.
func TestIDNSpellingsShareCacheEntry(t *testing.T) {
	var calls atomic.Int32
	var gotPath atomic.Value
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotPath.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"xn--mller-kva.zzidn"}`)
	}))
	defer fake.Close()
	serverlist.SetServersForTesting(map[string]string{"zzidn": fake.URL + "/"})
	t.Cleanup(func() { serverlist.SetServersForTesting(nil) })

	for i, name := range []string{
		"m\u00fcller.zzidn",
		"mu\u0308ller.zzidn",
		"M\u00dcLLER.ZZIDN",
		"m\u00fcller\u3002zzidn",
		"\uff4d\u00fcller.zzidn",
		"xn--mller-kva.zzidn",
	} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, "/"+url.PathEscape(name), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%q: status %d, body %s", name, w.Code, w.Body)
		}
		wantCache := "HIT"
		if i == 0 {
			wantCache = "MISS"
		}
		if got := w.Header().Get("X-Cache"); got != wantCache {
			t.Errorf("%q: X-Cache %q, want %q", name, got, wantCache)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("upstream queried %d times, want 1", n)
	}
	if p, _ := gotPath.Load().(string); p != "/domain/xn--mller-kva.zzidn" {
		t.Errorf("upstream path %q, want /domain/xn--mller-kva.zzidn", p)
	}
}
