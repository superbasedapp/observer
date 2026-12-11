package codex

import (
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestSessionFileMatcherResolvesRootsOncePerPass pins review round 3, S3
// for Codex: WatchPaths folds its roots by identity on every call, so a
// walk that tested each file through IsSessionFile resolved the roots per
// file. The matcher (what adapter.MatcherFor hands the watcher) answers as
// IsSessionFile does for every path, resolves the roots once for the whole
// pass, and resolves nothing for a name without the rollout shape, as
// IsSessionFile does not either. The relocation lookup is counted through
// the injected getenv, which every root resolution reads.
func TestSessionFileMatcherResolvesRootsOncePerPass(t *testing.T) {
	t.Parallel()
	moved := filepath.Join(t.TempDir(), "codex-home")
	sessions := filepath.Join(moved, "sessions")
	var lookups atomic.Int64
	a := New()
	a.getenv = func(k string) string {
		lookups.Add(1)
		if k == "CODEX_HOME" {
			return moved
		}
		return ""
	}
	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join(sessions, "2026", "12", "10", "rollout-a.jsonl"), true},
		{filepath.Join(sessions, "2026", "12", "10", "rollout-b.jsonl"), true},
		{filepath.Join(sessions, "rollout-c.jsonl"), true},
		{filepath.Join(sessions, "notes.jsonl"), false},
		{filepath.Join(sessions, "rollout-d.json"), false},
		{filepath.Join(t.TempDir(), "rollout-e.jsonl"), false},
	}
	for _, tc := range cases {
		if got := a.IsSessionFile(tc.path); got != tc.want {
			t.Fatalf("IsSessionFile(%s) = %v, want %v", tc.path, got, tc.want)
		}
	}

	lookups.Store(0)
	a.IsSessionFile(cases[0].path)
	perResolve := lookups.Load()
	if perResolve == 0 {
		t.Fatal("one root resolution read no relocation variable, so the count below proves nothing")
	}

	lookups.Store(0)
	match := adapter.MatcherFor(a)
	for range 3 {
		for _, tc := range cases {
			if got := match(tc.path); got != tc.want {
				t.Errorf("matcher(%s) = %v, want %v (as IsSessionFile)", tc.path, got, tc.want)
			}
		}
	}
	if got := lookups.Load(); got != perResolve {
		t.Errorf("a pass of %d paths resolved the roots with %d lookups, want %d (once)", 3*len(cases), got, perResolve)
	}

	lookups.Store(0)
	shapeless := adapter.MatcherFor(a)
	for _, p := range []string{filepath.Join(sessions, "notes.jsonl"), filepath.Join(sessions, "rollout-d.json")} {
		shapeless(p)
	}
	if got := lookups.Load(); got != 0 {
		t.Errorf("names without the rollout shape resolved the roots (%d lookups), want none", got)
	}
}
