package respcache

import "testing"

// TestCacheKeyForwardedHeaders: the forwarded answer-changing headers are
// part of the key and of the semantic partition (W2M-61 ruling SQ-3): the
// same body with another anthropic-beta is another key; the same headers,
// however the names are spelt, are the same key.
func TestCacheKeyForwardedHeaders(t *testing.T) {
	p := exactPolicy()
	with := func(h map[string][]string) Derived {
		r := baseReq()
		r.Headers = h
		d := Derive(p, r)
		if !d.Cacheable {
			t.Fatalf("not cacheable with headers %v: %s", h, d.Reason)
		}
		return d
	}
	key := func(d Derived) string { return KeyHash([]byte(salt), d.Material) }
	betaA := with(map[string][]string{"anthropic-beta": {"context-1m-2025-08-07"}})
	cases := []struct {
		name string
		h    map[string][]string
		same bool
	}{
		{"same_header_same_key", map[string][]string{"anthropic-beta": {"context-1m-2025-08-07"}}, true},
		{"name_case_ignored", map[string][]string{"Anthropic-Beta": {"context-1m-2025-08-07"}}, true},
		{"other_beta_other_key", map[string][]string{"anthropic-beta": {"interleaved-thinking-2025-05-14"}}, false},
		{"no_header_other_key", nil, false},
		{"extra_header_other_key", map[string][]string{"anthropic-beta": {"context-1m-2025-08-07"}, "anthropic-version": {"2023-06-01"}}, false},
		{"second_value_other_key", map[string][]string{"anthropic-beta": {"context-1m-2025-08-07", "x"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := with(c.h)
			if got := key(d) == key(betaA); got != c.same {
				t.Fatalf("same key = %t, want %t", got, c.same)
			}
			if got := string(d.Partition) == string(betaA.Partition); got != c.same {
				t.Fatalf("same semantic partition = %t, want %t", got, c.same)
			}
		})
	}
	// Value order counts (a header's values are forwarded in order); nil
	// and empty are both "none".
	ab := with(map[string][]string{"anthropic-beta": {"a", "b"}})
	ba := with(map[string][]string{"anthropic-beta": {"b", "a"}})
	if key(ab) == key(ba) {
		t.Fatal("reordered header values kept the key")
	}
	if key(with(nil)) != key(with(map[string][]string{})) {
		t.Fatal("nil and empty headers gave different keys")
	}
	// Two spellings of one name merge, in a fixed order.
	m1 := with(map[string][]string{"anthropic-beta": {"a"}, "Anthropic-Beta": {"b"}})
	m2 := with(map[string][]string{"Anthropic-Beta": {"b"}, "anthropic-beta": {"a"}})
	if key(m1) != key(m2) {
		t.Fatal("the merged spellings depend on map order")
	}
}

// TestHeaderKeyedHitAndMiss: through the service, a request differing from
// the stored one only in a forwarded header misses; the same headers hit.
func TestHeaderKeyedHitAndMiss(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	stored := baseReq()
	stored.Headers = map[string][]string{"anthropic-beta": {"context-1m-2025-08-07"}}
	if res := h.store1(stored, okOutcome(answer)); !res.Stored {
		t.Fatalf("not stored: %s", res.Reason)
	}
	same := baseReq()
	same.Headers = map[string][]string{"Anthropic-Beta": {"context-1m-2025-08-07"}}
	if _, ok := h.lookup(same); !ok {
		t.Fatal("the same body and headers missed")
	}
	other := baseReq()
	other.Headers = map[string][]string{"anthropic-beta": {"interleaved-thinking-2025-05-14"}}
	if _, ok := h.lookup(other); ok {
		t.Fatal("another anthropic-beta was served the stored answer")
	}
	if _, ok := h.lookup(baseReq()); ok {
		t.Fatal("a request without the header was served the stored answer")
	}
}
