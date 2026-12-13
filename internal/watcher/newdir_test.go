package watcher

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// watchEvents is what a Watch test waits on instead of a wall-clock budget
// (D2-5): the watch root's fsnotify registration and each committed ingest.
type watchEvents struct {
	registered chan string   // one send per root registered with fsnotify
	ingested   chan struct{} // one send per ingest that inserted a row
}

// hookWatchEvents installs both signals on w. Call it before Watch.
func hookWatchEvents(w *Watcher) *watchEvents {
	ev := &watchEvents{registered: make(chan string, 16), ingested: make(chan struct{}, 256)}
	w.addRoot = func(adder watchAdder, root string) addRecursiveResult {
		res := addRecursive(adder, root)
		// Never block the registration: a full buffer drops the signal
		// instead of stalling the root detector, and with it Watch's join.
		select {
		case ev.registered <- root:
		default:
		}
		return res
	}
	w.SetIngestNotifier(func(int, int) {
		select {
		case ev.ingested <- struct{}{}:
		default: // a send is already pending: the waiter re-checks anyway
		}
	})
	return ev
}

// eventGuard bounds a wait on an event. It only stops a hung test: a
// passing run returns at the event, however loaded the host is.
const eventGuard = 60 * time.Second

// waitRegistered waits until root has been registered with fsnotify. Events
// for it are dispatched from then on (Watch's loop starts once the
// registration pass returns, and fsnotify queues what happens meanwhile).
func (ev *watchEvents) waitRegistered(t *testing.T, root string) {
	t.Helper()
	timeout := time.NewTimer(eventGuard)
	defer timeout.Stop()
	for {
		select {
		case got := <-ev.registered:
			if got == root {
				return
			}
		case <-timeout.C:
			t.Fatalf("the watch root %s was never registered with fsnotify", root)
		}
	}
}

// waitIngest waits until cond holds, checking it now and after each
// committed ingest.
func (ev *watchEvents) waitIngest(t *testing.T, limit time.Duration, cond func() bool, msg string) {
	t.Helper()
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	for !cond() {
		select {
		case <-ev.ingested:
		case <-timeout.C:
			t.Fatal(msg)
		}
	}
}

// waitScanDone waits until the full scan Watch started has returned, so a
// file that appears afterwards can only reach the store through the live
// path under test.
func waitScanDone(t *testing.T, w *Watcher) {
	t.Helper()
	waitFor(t, eventGuard, w.fullScanDone.Load, "the initial scan never returned")
}

// TestWatchReadsFilesAlreadyInANewFolder pins node e2e N6 (v1.49.2): with
// the poller off, a session file that is already in a folder when the
// folder appears under a watched root (a new Claude Code project folder or
// Codex day folder written in one burst, or a tree `mkdir -p` made at once)
// is read when fsnotify reports the folder, not at the file's next write.
// The folder arrives by rename, so its file existed before any watch on it
// could: fsnotify reports the folder and nothing else. A file written later
// two levels down must raise its own event, so every subdirectory of the new
// folder is registered too.
func TestWatchReadsFilesAlreadyInANewFolder(t *testing.T) {
	t.Parallel()
	w, s, root := setup(t) // PollInterval 0: no poller, no discovery
	ev := hookWatchEvents(w)
	first, err := os.ReadFile(filepath.Join("..", "..", "testdata", "claudecode", "simple-session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join("..", "..", "testdata", "claudecode", "multi-tool-turn.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	staging := t.TempDir()
	nested := filepath.Join(staging, "project-a", "day", "12")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "first.jsonl"), first, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Watch(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	ev.waitRegistered(t, root)
	waitScanDone(t, w)
	if n, _ := s.CountActions(ctx); n != 0 {
		t.Fatalf("an empty root ingested %d actions", n)
	}

	if err := os.Rename(filepath.Join(staging, "project-a"), filepath.Join(root, "project-a")); err != nil {
		t.Fatal(err)
	}
	ev.waitIngest(t, eventGuard, func() bool {
		n, _ := s.CountActions(ctx)
		return n == 4
	}, "a session file already in a folder that appeared under the root was not read (it waits for its next write)")

	// The nested folder is watched: a new file there raises its own event.
	movedNested := filepath.Join(root, "project-a", "day", "12")
	if err := os.WriteFile(filepath.Join(movedNested, "second.jsonl"), second, 0o600); err != nil {
		t.Fatal(err)
	}
	ev.waitIngest(t, eventGuard, func() bool {
		n, _ := s.CountActions(ctx)
		return n > 4
	}, "a file written in a subdirectory of the new folder was not read: the subdirectory was not registered")
}

// recordingAdder records the directories readNewDir registers, in order,
// into the journal it shares with the schedule recorder.
type recordingAdder struct {
	mu      *sync.Mutex
	journal *[]string
}

func (r recordingAdder) Add(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.journal = append(*r.journal, "add "+filepath.ToSlash(name))
	return nil
}

// TestReadNewDirRegistersFirstThenReads pins readNewDir's order and
// filter: every directory of the new folder is registered before any file
// is read (a file written after the listing raises an event, one written
// before is listed, none falls between), every session file at any depth is
// read once in each of the two passes (now and the settle pass), one read at
// a time, a file the adapter does not recognize is not read, and a stopped
// daemon registers and reads nothing.
func TestReadNewDirRegistersFirstThenReads(t *testing.T) {
	t.Parallel()
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
	w, _, _ := pollFixture(t, 0, a)
	w.newDirSettle = 0
	dir := filepath.Join(a.root, "new")
	for _, p := range []string{"new/one.x", "new/sub/two.x", "new/sub/deep/three.x", "new/sub/notes.txt"} {
		full := filepath.Join(a.root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var mu sync.Mutex
	var journal []string
	adder := recordingAdder{mu: &mu, journal: &journal}
	var inFlight, maxInFlight int
	record := func(path string) {
		mu.Lock()
		inFlight++
		maxInFlight = max(maxInFlight, inFlight)
		rel, err := filepath.Rel(a.root, path)
		if err != nil {
			t.Error(err)
		} else {
			journal = append(journal, "read "+filepath.ToSlash(rel))
		}
		mu.Unlock()
		time.Sleep(5 * time.Millisecond) // a read takes time; another must not start meanwhile
		mu.Lock()
		inFlight--
		mu.Unlock()
	}
	n := w.readNewDir(context.Background(), adder, a, dir, func(_ adapter.Adapter, path string) { record(path) })
	if n != 3 {
		t.Errorf("readNewDir listed %d files, want 3", n)
	}

	slash := filepath.ToSlash(a.root)
	want := []string{
		"add " + slash + "/new",
		"add " + slash + "/new/sub",
		"add " + slash + "/new/sub/deep",
		"read new/one.x",
		"read new/sub/deep/three.x",
		"read new/sub/two.x",
		"read new/one.x",
		"read new/sub/deep/three.x",
		"read new/sub/two.x",
	}
	mu.Lock()
	got := slices.Clone(journal)
	most := maxInFlight
	mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("readNewDir did\n  %q\nwant\n  %q", got, want)
	}
	if most != 1 {
		t.Errorf("readNewDir ran %d reads at once, want one at a time", most)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mu.Lock()
	journal = nil
	mu.Unlock()
	if n := w.readNewDir(ctx, adder, a, dir, func(_ adapter.Adapter, path string) { record(path) }); n != 0 {
		t.Errorf("a stopped readNewDir listed %d files, want 0", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(journal) != 0 {
		t.Errorf("a stopped readNewDir did %q, want nothing", journal)
	}
}

// TestReadNewDirStopsDuringTheSettleWait pins that the wait between
// readNewDir's two passes ends with the daemon: a stop during it returns at
// once and skips the settle pass, so Watch's join never waits out the
// settle delay.
func TestReadNewDirStopsDuringTheSettleWait(t *testing.T) {
	t.Parallel()
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
	w, _, _ := pollFixture(t, 0, a)
	w.newDirSettle = eventGuard
	dir := filepath.Join(a.root, "new")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, ".x", 3)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	reads := 0
	read := func(adapter.Adapter, string) {
		mu.Lock()
		defer mu.Unlock()
		reads++
		if reads == 3 {
			// The daemon stops just after the first pass, while
			// readNewDir waits for the settle pass.
			time.AfterFunc(50*time.Millisecond, cancel)
		}
	}
	done := make(chan int, 1)
	go func() { done <- w.readNewDir(ctx, nopAdder{}, a, dir, read) }()
	select {
	case n := <-done:
		if n != 3 {
			t.Errorf("readNewDir listed %d files, want 3", n)
		}
	case <-time.After(eventGuard / 2):
		t.Fatal("readNewDir waited out the settle delay after the daemon stopped")
	}
	mu.Lock()
	defer mu.Unlock()
	if reads != 3 {
		t.Errorf("readNewDir made %d reads, want 3 (the first pass only)", reads)
	}
}

// inflightAdapter is an orderAdapter whose parses take a moment and count
// how many run at once.
type inflightAdapter struct {
	*orderAdapter
	mu        sync.Mutex
	running   int
	most      int
	completed int
}

func (a *inflightAdapter) ParseSessionFile(ctx context.Context, p string, off int64) (adapter.ParseResult, error) {
	a.mu.Lock()
	a.running++
	a.most = max(a.most, a.running)
	a.mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	res, err := a.orderAdapter.ParseSessionFile(ctx, p, off)
	a.mu.Lock()
	a.running--
	a.completed++
	a.mu.Unlock()
	return res, err
}

// TestWatchReadsNewFoldersOneFileAtATime pins review S1 (v1.49.2 WATCHPROJ
// round 3): the files of folders that appear under a root are read one at a
// time across every new folder, not handed to a timer each (which started
// every file's read at once, 300 ms and again 2 s later). Three folders of
// three files arrive by rename, so three readNewDir walks run together; no
// two of their 18 reads (two passes each) may overlap.
func TestWatchReadsNewFoldersOneFileAtATime(t *testing.T) {
	t.Parallel()
	a := &inflightAdapter{orderAdapter: &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}}
	w, _, _ := pollFixture(t, 0, a)
	w.newDirSettle = 20 * time.Millisecond
	ev := hookWatchEvents(w)
	staging := t.TempDir()
	folders := []string{"one", "two", "three"}
	for _, f := range folders {
		if err := os.MkdirAll(filepath.Join(staging, f), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFiles(t, filepath.Join(staging, f), ".x", 3)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Watch(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	ev.waitRegistered(t, a.root)
	waitScanDone(t, w)
	for _, f := range folders {
		if err := os.Rename(filepath.Join(staging, f), filepath.Join(a.root, f)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, eventGuard, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.completed >= 18
	}, "the files of three new folders were not each read twice")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.most != 1 {
		t.Errorf("%d reads of new folders' files ran at once, want one at a time", a.most)
	}
}
