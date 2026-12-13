package watcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestDiscoverySkipsOnlyWhatItsPreviousWalkRecorded pins v1.49.2 D2-4
// (WATCHER-POLL r3 review N9): a discovery walk skips the adapter's
// session-file check only for a path its previous walk of the same root
// recorded, never for a path the poll planner merely tracks. A tracked path
// can be an orphan cursor row (a file an adapter accepted once and now
// rejects, or a row a removed adapter left): if tracking alone skipped the
// check, discovery would record the orphan as a session file of this
// adapter, and once its row went away hand it to the poller, which would
// refuse it on every cold sweep. So an orphan is checked on every walk and
// never recorded, while a real session file is checked on its first walk
// only.
func TestDiscoverySkipsOnlyWhatItsPreviousWalkRecorded(t *testing.T) {
	t.Parallel()
	a := &checkCountAdapter{orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}}
	session := filepath.Join(a.root, "a.x")
	orphan := filepath.Join(a.root, "orphan.txt")
	for _, p := range []string{session, orphan} {
		if err := os.WriteFile(p, []byte("line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, _, _ := pollFixture(t, time.Hour, a)
	// Both files carry a cursor row the planner has loaded: both are
	// tracked.
	now := time.Now()
	w.poll.plan(now, 2*time.Second, []store.CursorEntry{
		{SourceFile: orphan, ByteOffset: 5, LastParsed: now.Add(-time.Hour)},
		{SourceFile: session, ByteOffset: 5, LastParsed: now.Add(-time.Hour)},
	})
	if !w.poll.tracked(orphan) || !w.poll.tracked(session) {
		t.Fatal("the planner does not track the seeded rows, so the test proves nothing")
	}
	ctx := context.Background()
	key := a.Name() + "\x00" + a.root

	for walk := 1; walk <= 3; walk++ {
		w.discoverOnce(ctx)
		checks := a.takeChecks()
		if got := checks["orphan.txt"]; got != 1 {
			t.Errorf("walk %d checked the tracked orphan %d times, want once: tracking alone must not skip the check", walk, got)
		}
		wantSession := 0
		if walk == 1 {
			wantSession = 1
		}
		if got := checks["a.x"]; got != wantSession {
			t.Errorf("walk %d checked the session file %d times, want %d", walk, got, wantSession)
		}
		w.discoverMu.Lock()
		_, recorded := w.discoverSeen[key][orphan]
		_, sessionRecorded := w.discoverSeen[key][session]
		w.discoverMu.Unlock()
		if recorded {
			t.Errorf("walk %d recorded the orphan as a session file of %s", walk, a.Name())
		}
		if !sessionRecorded {
			t.Errorf("walk %d did not record the session file", walk)
		}
	}
}

// TestDiscoverySkipsOnlyWhatThisAdaptersWalkRecorded pins the other half of
// N9's rule: what a walk recorded is kept per adapter AND root, so two
// adapters that watch the same folder (a tool and its retagged sibling, or
// two tools that share a home) never skip each other's checks. If the
// record were kept per root alone, the second adapter's walk would replace
// the first's, and the first would then skip the check for the second's
// files and record them as its own.
func TestDiscoverySkipsOnlyWhatThisAdaptersWalkRecorded(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	x := &checkCountAdapter{orderAdapter: orderAdapter{name: "aaa", root: root, ext: ".x", journal: &parseJournal{}}}
	y := &checkCountAdapter{orderAdapter: orderAdapter{name: "bbb", root: root, ext: ".y", journal: &parseJournal{}}}
	for _, name := range []string{"a.x", "b.y"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, _, _ := pollFixture(t, time.Hour, x, y)
	ctx := context.Background()
	for walk := 1; walk <= 3; walk++ {
		w.discoverOnce(ctx)
		for _, tc := range []struct {
			a          *checkCountAdapter
			own, other string
		}{{x, "a.x", "b.y"}, {y, "b.y", "a.x"}} {
			checks := tc.a.takeChecks()
			wantOwn := 0
			if walk == 1 {
				wantOwn = 1
			}
			if got := checks[tc.own]; got != wantOwn {
				t.Errorf("walk %d: %s checked its own file %s %d times, want %d", walk, tc.a.Name(), tc.own, got, wantOwn)
			}
			if got := checks[tc.other]; got != 1 {
				t.Errorf("walk %d: %s checked the other adapter's file %s %d times, want once", walk, tc.a.Name(), tc.other, got)
			}
			w.discoverMu.Lock()
			seen := w.discoverSeen[tc.a.Name()+"\x00"+root]
			_, ownRecorded := seen[filepath.Join(root, tc.own)]
			_, otherRecorded := seen[filepath.Join(root, tc.other)]
			w.discoverMu.Unlock()
			if !ownRecorded {
				t.Errorf("walk %d: %s did not record its own file %s", walk, tc.a.Name(), tc.own)
			}
			if otherRecorded {
				t.Errorf("walk %d: %s recorded the other adapter's file %s as its own", walk, tc.a.Name(), tc.other)
			}
		}
	}
}

// passMatcherAdapter hands out a fresh matcher per SessionFileMatcher call
// and records any call to one after the test has closed it (its walk has
// returned).
type passMatcherAdapter struct {
	orderAdapter
	roots []string

	mu       sync.Mutex
	open     []*passMatcher
	made     int
	lateUses []string
}

type passMatcher struct {
	closed bool
}

func (p *passMatcherAdapter) WatchPaths() []string { return p.roots }

func (p *passMatcherAdapter) SessionFileMatcher() func(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := &passMatcher{}
	p.open = append(p.open, m)
	p.made++
	return func(path string) bool {
		p.mu.Lock()
		if m.closed {
			p.lateUses = append(p.lateUses, filepath.Base(path))
		}
		p.mu.Unlock()
		return p.orderAdapter.IsSessionFile(path)
	}
}

// endWalk closes every matcher handed out so far and returns how many were
// made since the last call.
func (p *passMatcherAdapter) endWalk() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.open {
		m.closed = true
	}
	p.open = nil
	n := p.made
	p.made = 0
	return n
}

func (p *passMatcherAdapter) late() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.lateUses...)
}

// TestWalkMatcherServesOneWalk pins v1.49.2 D2-4 (WATCHER-POLL r3 review
// N10): the matcher an adapter offers serves one walk of one root and is
// never kept for a later walk. A matcher resolves the adapter's roots once
// (Codex and Claude Code read CODEX_HOME / CLAUDE_CONFIG_DIR then), so one
// kept across walks would go on answering from the roots of the walk that
// made it after the adapter's roots moved. Every walk is covered: discovery
// (each walk is given a new file, so its matcher is consulted), the full
// scan, the hot-add walk and the walk of a folder created under a root.
// With two roots each root's walk makes its own.
func TestWalkMatcherServesOneWalk(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	rootA, rootB := filepath.Join(home, "a"), filepath.Join(home, "b")
	for _, r := range []string{rootA, rootB} {
		if err := os.MkdirAll(r, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a := &passMatcherAdapter{orderAdapter: orderAdapter{name: "aaa", root: rootA, ext: ".x", journal: &parseJournal{}}, roots: []string{rootA, rootB}}
	w, _, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()
	newFile := func(i int) {
		t.Helper()
		for _, r := range []string{rootA, rootB} {
			if err := os.WriteFile(filepath.Join(r, fmt.Sprintf("f%d.x", i)), []byte("line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	walks := []struct {
		name  string
		roots int
		run   func()
	}{
		{"first discovery walk", 2, func() { w.discoverOnce(ctx) }},
		{"second discovery walk", 2, func() { w.discoverOnce(ctx) }},
		{"third discovery walk", 2, func() { w.discoverOnce(ctx) }},
		{"full scan", 2, func() {
			if _, err := w.Scan(ctx); err != nil {
				t.Fatal(err)
			}
		}},
		{"hot-add walk", 1, func() { w.walkRoot(ctx, a, rootB, false, nil) }},
		{"new folder walk", 1, func() {
			dir := filepath.Join(rootA, "new")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "n.x"), []byte("line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			w.readNewDir(ctx, nopAdder{}, a, dir, func(adapter.Adapter, string) {})
		}},
	}
	for i, walk := range walks {
		newFile(i)
		walk.run()
		if got := a.endWalk(); got != walk.roots {
			t.Errorf("%s made %d matchers for %d root walks, want one each", walk.name, got, walk.roots)
		}
		if late := a.late(); len(late) > 0 {
			t.Fatalf("%s asked a matcher an earlier walk made about %v: a matcher serves one walk", walk.name, late)
		}
	}
}

// nopAdder registers nothing.
type nopAdder struct{}

func (nopAdder) Add(string) error { return nil }

// TestBudgetWalkUsesOneMatcherPerRoot pins the budget-capture walk to the
// same rule as the other walks (WATCHER-POLL review follow-up): it tests
// each file with one matcher made for the walk of the root, never with the
// adapter's per-call IsSessionFile, which for Codex and Claude Code
// resolves the roots again on every file.
func TestBudgetWalkUsesOneMatcherPerRoot(t *testing.T) {
	t.Parallel()
	a := &matcherCountAdapter{orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}}
	const files = 12
	writeFiles(t, a.root, ".x", files)
	if err := os.WriteFile(filepath.Join(a.root, "notes.txt"), []byte("not a session\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, _, _ := pollFixture(t, time.Hour, a)
	var report budgetCaptureReport
	w.walkBudgetRoot(context.Background(), a, a.root, &report)
	if got := a.makes.Load(); got != 1 {
		t.Errorf("the budget walk of one root made %d matchers, want 1", got)
	}
	if got := a.matched.Load(); got != files+1 {
		t.Errorf("the matcher was asked %d times, want once for each of the %d files", got, files+1)
	}
	if got := a.direct.Load(); got != 0 {
		t.Errorf("the budget walk called IsSessionFile %d times, want none", got)
	}
	if report.filesSeen != files {
		t.Errorf("the budget walk saw %d session files, want %d", report.filesSeen, files)
	}
}
