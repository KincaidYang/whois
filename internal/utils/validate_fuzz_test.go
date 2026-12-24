package utils

import "testing"

// FuzzClassifyResource checks that no query string makes the classifier panic,
// and that a canonical form classifies as itself: cache keys and upstream
// queries are built from it, so it must not change when classified again.
func FuzzClassifyResource(f *testing.F) {
	for _, s := range []string{
		"example.com", "example.com.", "müller.de", "例子。中国", "xn--fsqu00a.xn--fiqs8s",
		"r3---sn-ab5l6nzr.googlevideo.com", "192.0.2.5/24", "::ffff:192.0.2.1",
		"2001:db8::1/32", "::ffff:192.0.2.1/120", "AS12345", "12345", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		kind, canonical := ClassifyResource(s)
		kind2, canonical2 := ClassifyResource(canonical)
		if kind2 != kind || canonical2 != canonical {
			t.Errorf("ClassifyResource(%q) = (%q, %q), which classifies as (%q, %q)",
				s, kind, canonical, kind2, canonical2)
		}
	})
}
