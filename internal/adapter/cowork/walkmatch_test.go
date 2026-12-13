package cowork

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/adapter"
	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestSessionFileMatcherResolvesRootsOncePerPass pins the Cowork matcher
// (v1.49.2 WATCHER-POLL follow-up): WatchPaths enumerates every home's
// candidate roots and folds them by identity on every call, so a walk that
// tested each file through IsSessionFile resolved the roots per file. The
// matcher (what adapter.MatcherFor hands the watcher) answers as
// IsSessionFile does for every path, resolves the roots once for the whole
// pass, resolves nothing for a name without the audit.jsonl shape, and
// serves one pass: the next matcher sees a home that moved, the old one
// keeps the roots it resolved. Root resolutions are counted through the
// allHomesFunc seam, which every WatchPaths call reads once. Not parallel:
// the seam is a package variable.
func TestSessionFileMatcherResolvesRootsOncePerPass(t *testing.T) {
	first := t.TempDir()
	second := t.TempDir()
	rootOf := func(home string) string {
		return filepath.Join(home, "Library", "Application Support", "Claude", "local-agent-mode-sessions")
	}
	for _, h := range []string{first, second} {
		if err := os.MkdirAll(rootOf(h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	home := first
	resolves := 0
	orig := allHomesFunc
	t.Cleanup(func() { allHomesFunc = orig })
	allHomesFunc = func() []crossmount.HomeRoot {
		resolves++
		return []crossmount.HomeRoot{{OS: crossmount.OSDarwin, Path: home}}
	}

	root := rootOf(first)
	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join(root, "org", "local_1", "audit.jsonl"), true},
		{filepath.Join(root, "org", "local_2", "audit.jsonl"), true},
		{filepath.Join(root, "local_3", "audit.jsonl"), true},
		{filepath.Join(root, "org", "local_1", "events.jsonl"), false},
		{filepath.Join(root, "org", "remote_1", "audit.jsonl"), false},
		{filepath.Join(t.TempDir(), "local_4", "audit.jsonl"), false},
	}
	a := New()
	for _, tc := range cases {
		if got := a.IsSessionFile(tc.path); got != tc.want {
			t.Fatalf("IsSessionFile(%s) = %v, want %v", tc.path, got, tc.want)
		}
	}

	resolves = 0
	match := adapter.MatcherFor(a)
	for range 3 {
		for _, tc := range cases {
			if got := match(tc.path); got != tc.want {
				t.Errorf("matcher(%s) = %v, want %v (as IsSessionFile)", tc.path, got, tc.want)
			}
		}
	}
	if resolves != 1 {
		t.Errorf("a pass of %d paths resolved the roots %d times, want once", 3*len(cases), resolves)
	}

	resolves = 0
	shapeless := adapter.MatcherFor(a)
	shapeless(cases[3].path)
	shapeless(cases[4].path)
	if resolves != 0 {
		t.Errorf("names without the audit.jsonl shape resolved the roots %d times, want none", resolves)
	}

	moved := filepath.Join(rootOf(second), "local_5", "audit.jsonl")
	home = second
	next := adapter.MatcherFor(a)
	if !next(moved) || next(cases[0].path) {
		t.Errorf("the next pass's matcher: moved home = %v, old home = %v, want true, false", next(moved), next(cases[0].path))
	}
	if !match(cases[0].path) || match(moved) {
		t.Error("the first pass's matcher changed its roots, want the roots it resolved")
	}
}
