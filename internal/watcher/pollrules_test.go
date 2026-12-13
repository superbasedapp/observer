package watcher

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestPollerReportsAFailedStatToThePlanner pins a rule of the WATCHER-POLL
// review (N4, mutation M18): when the poller's stat of a target fails, it
// tells the planner. A file discovery handed over that has since vanished
// (no cursor row, stat says it does not exist) is dropped, so the poller
// stops checking it; a stat that fails for another reason (permission, a
// flaky mount) keeps the file, since it may still be there.
func TestPollerReportsAFailedStatToThePlanner(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		statErr     error
		wantTracked bool
	}{
		{"vanished", &fs.PathError{Op: "stat", Path: "new.x", Err: fs.ErrNotExist}, false},
		{"unreadable", &fs.PathError{Op: "stat", Path: "new.x", Err: fs.ErrPermission}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
			w, _, _ := pollFixture(t, time.Hour, a)
			path := filepath.Join(a.root, "new.x")
			var mu sync.Mutex
			stats := 0
			w.pollStat = func(p string) (fs.FileInfo, error) {
				if p == path {
					mu.Lock()
					stats++
					mu.Unlock()
					return nil, tc.statErr
				}
				return os.Stat(p)
			}
			w.poll.markDiscovered(path, w.now())
			if err := w.pollCursors(context.Background()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			n := stats
			mu.Unlock()
			if n == 0 {
				t.Fatal("the poll pass never stat'ed the discovered file, so the test proves nothing")
			}
			if got := w.poll.tracked(path); got != tc.wantTracked {
				t.Errorf("after a stat that failed with %v: tracked = %v, want %v", tc.statErr, got, tc.wantTracked)
			}
		})
	}
}

// TestDiscoveryLeavesABusyFileToThePoller pins a rule of the WATCHER-POLL
// review (N4, mutation M20): a new file that another path is processing
// right now (fsnotify or a scan holds its per-file lock) is not processed by
// discovery, which would queue the whole walk behind that lock. It is handed
// to the poller instead, which reads it on a later tick.
func TestDiscoveryLeavesABusyFileToThePoller(t *testing.T) {
	t.Parallel()
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
	w, s, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()
	w.discoverOnce(ctx) // the first walk only records the root

	path := filepath.Join(a.root, "new.x")
	if err := os.WriteFile(path, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mu, err := w.lockProcessFile(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- w.discoverOnce(ctx) }()
	select {
	case n := <-done:
		if n != 1 {
			t.Errorf("discovery picked up %d new files, want 1", n)
		}
	case <-time.After(eventGuard):
		mu.Unlock()
		<-done
		t.Fatal("discovery waited for the busy file's lock instead of leaving the file to the poller")
	}
	if slices.Contains(a.journal.snapshot(), "aaa/new.x") {
		t.Error("discovery processed a file another path held")
	}
	if !w.poll.tracked(path) {
		t.Error("discovery did not hand the busy file to the poller")
	}

	mu.Unlock()
	if err := w.pollCursors(ctx); err != nil {
		t.Fatal(err)
	}
	if off, err := s.GetCursor(ctx, path); err != nil || off != int64(len("line\n")) {
		t.Errorf("the poller did not read the file once it was free: cursor %d (%v)", off, err)
	}
}

// TestPollerLeavesAShortNonRotatingFile pins the negative side of the
// poller's truncate rule (WATCHER-POLL review N5, mutation M22): a file
// shorter than its cursor whose adapter did not declare that it rotates in
// place (RewindsOnTruncate) is not re-processed; nothing past the cursor
// exists. The positive side, a rotating file re-read from the start, is
// TestPollerRewindsRotatedCursorHooksLog. A behind file in the same pass is
// read, so the pass is known to have run.
func TestPollerLeavesAShortNonRotatingFile(t *testing.T) {
	t.Parallel()
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
	w, s, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()
	short := filepath.Join(a.root, "short.x")
	behind := filepath.Join(a.root, "behind.x")
	for _, p := range []string{short, behind} {
		if err := os.WriteFile(p, []byte("line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const pastEnd = 100
	if err := s.SetCursor(ctx, short, pastEnd); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCursor(ctx, behind, 1); err != nil {
		t.Fatal(err)
	}
	if err := w.pollCursors(ctx); err != nil {
		t.Fatal(err)
	}
	parsed := a.journal.snapshot()
	if !slices.Contains(parsed, "aaa/behind.x") {
		t.Fatalf("the pass did not read the behind file (parsed %v), so the test proves nothing", parsed)
	}
	if slices.Contains(parsed, "aaa/short.x") {
		t.Errorf("a non-rotating file shorter than its cursor was re-processed (parsed %v)", parsed)
	}
	if off, err := s.GetCursor(ctx, short); err != nil || off != pastEnd {
		t.Errorf("the short file's cursor is %d (%v), want %d unchanged", off, err, pastEnd)
	}
}
