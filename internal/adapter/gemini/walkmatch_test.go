package gemini

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestSessionFileMatcherResolvesRootsOncePerPass pins the Gemini matcher
// (v1.49.2 WATCHER-POLL follow-up): WatchPaths resolves the Xcode Gemini
// home on every call and folds the roots by identity when it exists, so a
// walk that tested each file through IsSessionFile resolved the roots per
// file. The matcher (what adapter.MatcherFor hands the watcher) answers as
// IsSessionFile does for every path, resolves the roots once for the whole
// pass, resolves nothing for a path without a session shape, and serves
// one pass: the next matcher sees an Xcode home that appeared, the old one
// keeps the roots it resolved. Root resolutions are counted through the
// xcodeRootFn seam, which every WatchPaths call reads once.
func TestSessionFileMatcherResolvesRootsOncePerPass(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	native := filepath.Join(base, "user", ".gemini", "tmp")
	xcode := filepath.Join(base, "xcode", ".gemini", "tmp")
	for _, d := range []string{native, xcode} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var resolves atomic.Int64
	var xcodeHome atomic.Value
	xcodeHome.Store(xcode)
	a := NewWithOptions(nil, native)
	a.xcodeRootFn = func() string {
		resolves.Add(1)
		return xcodeHome.Load().(string)
	}

	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join(native, "h1", "chats", "session-2026-12-11T10-00-00000001.jsonl"), true},
		{filepath.Join(native, "h2", "chats", "session-2026-12-11T10-00-00000002.json"), true},
		{filepath.Join(xcode, "h3", "chats", "session-2026-12-11T10-00-00000003.jsonl"), true},
		{filepath.Join(native, "h1", "logs.json"), false},
		{filepath.Join(native, "h1", "chats", "notes.jsonl"), false},
		{filepath.Join(base, "other", ".gemini", "tmp", "h4", "chats", "session-4.jsonl"), false},
	}
	for _, tc := range cases {
		if got := a.IsSessionFile(tc.path); got != tc.want {
			t.Fatalf("IsSessionFile(%s) = %v, want %v", tc.path, got, tc.want)
		}
	}

	resolves.Store(0)
	match := adapter.MatcherFor(a)
	for range 3 {
		for _, tc := range cases {
			if got := match(tc.path); got != tc.want {
				t.Errorf("matcher(%s) = %v, want %v (as IsSessionFile)", tc.path, got, tc.want)
			}
		}
	}
	if got := resolves.Load(); got != 1 {
		t.Errorf("a pass of %d paths resolved the roots %d times, want once", 3*len(cases), got)
	}

	resolves.Store(0)
	shapeless := adapter.MatcherFor(a)
	shapeless(cases[3].path)
	shapeless(cases[4].path)
	if got := resolves.Load(); got != 0 {
		t.Errorf("paths without a session shape resolved the roots %d times, want none", got)
	}

	// The Xcode home is gone for one pass, then back for the next.
	xcodeHome.Store("")
	without := adapter.MatcherFor(a)
	if without(cases[2].path) {
		t.Error("a pass with no Xcode home matched a chat under it")
	}
	xcodeHome.Store(xcode)
	with := adapter.MatcherFor(a)
	if !with(cases[2].path) {
		t.Error("the next pass's matcher did not see the Xcode home")
	}
	if without(cases[2].path) {
		t.Error("the earlier pass's matcher changed its roots, want the roots it resolved")
	}
}
