package utils

import (
	"strings"
	"testing"
)

func TestIsASN(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		{"AS12345", true},
		{"as12345", true},
		{"asn67890", true},
		{"ASN67890", true},
		{"12345", true},
		{"ASD12345", false},
		{"asn", false},
		{"", false},
	}

	for _, test := range tests {
		result := IsASN(test.input)
		if result != test.expected {
			t.Errorf("IsASN(%q) = %v; want %v", test.input, result, test.expected)
		}
	}
}

func TestClassifyResource(t *testing.T) {
	tests := []struct {
		input     string
		kind      string
		canonical string
	}{
		{"192.0.2.1", KindIP, "192.0.2.1"},
		{"2001:db8::", KindIP, "2001:db8::"},
		// Equivalent spellings of one address must collapse to one canonical
		// form, so they share a cache entry instead of one entry per spelling.
		{"2001:0db8:0:0:0:0:0:1", KindIP, "2001:db8::1"},
		{"2001:db8:0000::0001", KindIP, "2001:db8::1"},
		{"::ffff:192.0.2.1", KindIP, "192.0.2.1"},
		{"192.0.2.0/24", KindIP, "192.0.2.0/24"},
		// A prefix with host bits set names the same network (RFC 9082 defines
		// the ip query as the network), so the bits are masked off.
		{"192.0.2.5/24", KindIP, "192.0.2.0/24"},
		{"2001:db8::1/32", KindIP, "2001:db8::/32"},
		{"192.0.2.0/33", KindUnknown, "192.0.2.0/33"}, // mask too long for IPv4
		{"192.0.2.0/", KindUnknown, "192.0.2.0/"},
		{"as12345", KindASN, "as12345"},
		{"12345", KindASN, "12345"},
		{"example.com", KindDomain, "example.com"},
		{"例子.中国", KindDomain, "xn--fsqu00a.xn--fiqs8s"},
		// Equivalent spellings of one name share one canonical form.
		{"例子。中国", KindDomain, "xn--fsqu00a.xn--fiqs8s"},     // ideographic full stop
		{"例子．中国", KindDomain, "xn--fsqu00a.xn--fiqs8s"},     // full-width full stop
		{"m\u00fcller.de", KindDomain, "xn--mller-kva.de"},  // precomposed ü
		{"mu\u0308ller.de", KindDomain, "xn--mller-kva.de"}, // u + combining diaeresis
		{"\uff45xample.com", KindDomain, "example.com"},     // full-width e
		{"r3---sn-ab5l6nzr.googlevideo.com", KindDomain, "r3---sn-ab5l6nzr.googlevideo.com"},
		{"\u200dexample.com", KindUnknown, "\u200dexample.com"}, // stray zero-width joiner
		{"example.com/24", KindUnknown, "example.com/24"},
		{"!!not-valid!!", KindUnknown, "!!not-valid!!"},
		{"", KindUnknown, ""},
	}

	for _, test := range tests {
		kind, canonical := ClassifyResource(test.input)
		if kind != test.kind || canonical != test.canonical {
			t.Errorf("ClassifyResource(%q) = (%q, %q); want (%q, %q)",
				test.input, kind, canonical, test.kind, test.canonical)
		}
	}
}

func TestDomainASCIIValidity(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"sub.sub.example.com", true},
		{"-example.com", false},
		{"example-.com", false},
		{"example..com", false},
		{"example", false},
		{"123.com", true},
		{"example.c", false},             // TLD too short
		{"exa_mple.com", false},          // Invalid character
		{"müller.de", true},              // IDN (Latin with diacritics)
		{"例子.cn", true},                  // IDN (Chinese label, ASCII TLD)
		{"例子.中国", true},                  // IDN with internationalized (punycode) TLD
		{"xn--fsqu00a.xn--fiqs8s", true}, // already-punycode IDN + punycode TLD
		{"example." + strings.Repeat("a", 63), true},
		{"example." + strings.Repeat("a", 64), false}, // TLD label over 63 octets
		{"xn--zz.com", false},                         // invalid punycode
	}

	// Every label is within its own 63-octet limit, but the whole name is
	// 254 octets — one over RFC 1035's 253 — until the TLD is shortened.
	label := strings.Repeat("a", 63)
	tooLong := label + "." + label + "." + label + "." + label[:58] + ".com"
	atLimit := label + "." + label + "." + label + "." + label[:58] + ".co"
	tests = append(tests,
		struct {
			input    string
			expected bool
		}{tooLong, false},
		struct {
			input    string
			expected bool
		}{atLimit, true},
	)
	if len(tooLong) != 254 || len(atLimit) != 253 {
		t.Fatalf("fixture lengths %d/%d, want 254/253", len(tooLong), len(atLimit))
	}

	for _, test := range tests {
		_, result := domainASCII(test.input)
		if result != test.expected {
			t.Errorf("domainASCII(%q) valid = %v; want %v", test.input, result, test.expected)
		}
	}
}

// TestTrailingDot verifies the fully qualified spelling of a name is the same
// name, and that only one trailing dot is accepted.
func TestTrailingDot(t *testing.T) {
	for in, want := range map[string]string{
		"example.com.": "example.com",
		"例子。中国。":       "xn--fsqu00a.xn--fiqs8s",
		"müller.de.":   "xn--mller-kva.de",
	} {
		if kind, got := ClassifyResource(in); kind != KindDomain || got != want {
			t.Errorf("ClassifyResource(%q) = %s, %q; want domain, %q", in, kind, got, want)
		}
	}
	for _, in := range []string{".", "com.", "example.com..", "192.0.2.1."} {
		if kind, _ := ClassifyResource(in); kind != KindUnknown {
			t.Errorf("ClassifyResource(%q) = %s, want unknown", in, kind)
		}
	}
}
