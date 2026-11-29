package resultscan

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

// TestTaintStateBoundedNoContent: the store holds at most MaxSessions
// sessions (LRU), drops any name outside the taint vocabulary (so result
// content can never land in it), expires idle sessions, and ignores an
// empty session.
func TestTaintStateBoundedNoContent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := NewTaintStore(3, time.Hour)
	s.Record("acme", "s1", []string{"pii.card", "4532015112830366", "my secret text", "pii"}, now)
	if got := s.Names("acme", "s1"); !reflect.DeepEqual(got, []string{"pii", "pii.card"}) {
		t.Fatalf("names = %v: only vocabulary names may be kept", got)
	}
	s.Record("acme", "", []string{"pii"}, now)
	s.Record("acme", "s-empty", []string{"not-a-taint"}, now)
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1 (empty session and empty name set are not recorded)", s.Len())
	}
	for i := 2; i <= 5; i++ {
		s.Record("acme", fmt.Sprintf("s%d", i), []string{"secrets"}, now)
	}
	if s.Len() != 3 {
		t.Fatalf("Len = %d, want the bound 3", s.Len())
	}
	if s.Match("acme", "s1", []string{"pii"}, now) != "" {
		t.Fatal("the least recently touched session must have been evicted")
	}
	if s.Match("acme", "s5", []string{"pii", "secrets"}, now) != "secrets" {
		t.Fatal("s5 lost its taint")
	}
	if s.Match("other-org", "s5", []string{"secrets"}, now) != "" {
		t.Fatal("taints leak across orgs")
	}
	if s.Match("acme", "s5", []string{"secrets"}, now.Add(2*time.Hour)) != "" {
		t.Fatal("an idle session past the TTL must not match")
	}
	if got := SessionKey("", "", "jti-1", "sub"); got != "jti:jti-1" {
		t.Fatalf("SessionKey fallback = %q", got)
	}
	if SessionKey("", "", "", "") != "" {
		t.Fatal("no identity, no key")
	}
}
