package claudecode

import (
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestSessionFileMatcherResolvesRootsOncePerPass pins review round 3, S3
// for Claude Code: with a relocated profile (CLAUDE_CONFIG_DIR) WatchPaths
// folds its roots by identity on every call, and on DrvFs testing each
// walked file through IsSessionFile made one discovery walk take 27 to
// 68 s. The matcher (what adapter.MatcherFor hands the watcher) answers as
// IsSessionFile does for every path, resolves the roots once for the whole
// pass, and resolves nothing for a name that is not .jsonl. The relocation
// lookup is counted through the injected getenv, which every root
// resolution reads.
func TestSessionFileMatcherResolvesRootsOncePerPass(t *testing.T) {
	t.Parallel()
	moved := filepath.Join(t.TempDir(), "claude-work")
	projects := filepath.Join(moved, "projects")
	var lookups atomic.Int64
	a := New()
	a.getenv = func(k string) string {
		lookups.Add(1)
		if k == "CLAUDE_CONFIG_DIR" {
			return moved
		}
		return ""
	}
	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join(projects, "p", "a.jsonl"), true},
		{filepath.Join(projects, "p", "b.jsonl"), true},
		{filepath.Join(projects, "q", "sub", "c.jsonl"), true},
		{filepath.Join(projects, "p", "d.json"), false},
		{filepath.Join(t.TempDir(), "e.jsonl"), false},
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
	shapeless(filepath.Join(projects, "p", "d.json"))
	if got := lookups.Load(); got != 0 {
		t.Errorf("a name that is not .jsonl resolved the roots (%d lookups), want none", got)
	}
}

// TestSessionFileMatcherServesOnePass pins the adapter's half of the rule "a
// walk matcher serves one pass" (v1.49.2 D2-4, WATCHER-POLL r3 N10): the
// roots a matcher resolved belong to its own pass, and the next pass's
// matcher resolves them again, so CLAUDE_CONFIG_DIR set or moved between
// two walks is seen by the next walk. A matcher kept on the adapter, or
// roots cached across matchers, would hide the relocation until the daemon
// restarted. The watcher's half (one matcher per walk, never reused) is
// internal/watcher's TestWalkMatcherServesOneWalk.
func TestSessionFileMatcherServesOnePass(t *testing.T) {
	t.Parallel()
	first := filepath.Join(t.TempDir(), "claude-first")
	second := filepath.Join(t.TempDir(), "claude-second")
	var dir atomic.Value
	dir.Store(first)
	a := New()
	a.getenv = func(k string) string {
		if k == "CLAUDE_CONFIG_DIR" {
			return dir.Load().(string)
		}
		return ""
	}
	inFirst := filepath.Join(first, "projects", "p", "a.jsonl")
	inSecond := filepath.Join(second, "projects", "p", "b.jsonl")

	pass1 := adapter.MatcherFor(a)
	if !pass1(inFirst) || pass1(inSecond) {
		t.Fatalf("pass 1: matcher(first) = %v, matcher(second) = %v, want true, false", pass1(inFirst), pass1(inSecond))
	}
	dir.Store(second)
	pass2 := adapter.MatcherFor(a)
	if !pass2(inSecond) {
		t.Error("pass 2: the next pass's matcher did not see the relocated CLAUDE_CONFIG_DIR")
	}
	if pass2(inFirst) {
		t.Error("pass 2: the next pass's matcher still matched the old CLAUDE_CONFIG_DIR")
	}
	if !pass1(inFirst) || pass1(inSecond) {
		t.Error("pass 1's matcher changed its roots mid-pass, want the roots it resolved")
	}
}
