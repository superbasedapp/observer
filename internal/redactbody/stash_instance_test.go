package redactbody

import "testing"

// TestStashPutRefusesAnOccupiedKey (W2M-64, L-237): a key already held is
// refused, never overwritten, so the plan stays with the request that put
// it; once taken, the key is free again.
func TestStashPutRefusesAnOccupiedKey(t *testing.T) {
	s := NewStash(0, 0, nil)
	first := secretPlan()
	second := Plan{BodyDigest: Digest([]byte("other")), Edits: []Edit{{Index: 3, Spans: []Span{{Start: 0, End: 1, Replacement: "[R]"}}}}}
	if !s.Put("org", "gwi-one", first) {
		t.Fatal("Put refused a free key")
	}
	if s.Put("org", "gwi-one", second) {
		t.Fatal("Put overwrote a held plan")
	}
	p, ok, err := s.Take("org", "gwi-one")
	if !ok || err != nil || p.BodyDigest != first.BodyDigest || len(p.Edits) != 1 || p.Edits[0].Index != 0 {
		t.Fatalf("Take = %v %v %v, want the first request's plan", p, ok, err)
	}
	if !s.Put("org", "gwi-one", second) {
		t.Fatal("Put refused a key freed by its take")
	}
	// Another org's plan under the same id is its own key.
	if !s.Put("org-2", "gwi-one", first) {
		t.Fatal("Put refused the same id under another org")
	}
}
