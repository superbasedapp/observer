package watcher

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// pollFixture is fairScanFixture plus the raw database handle, so a test
// can seed parse_cursors rows with any last_parsed stamp.
func pollFixture(t *testing.T, pollInterval time.Duration, adapters ...adapter.Adapter) (*Watcher, *store.Store, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	database, err := dbtemplate.Open(ctx, db.Options{Path: filepath.Join(t.TempDir(), "w.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	s := store.New(database)
	reg := adapter.NewRegistry()
	for _, a := range adapters {
		reg.Register(a)
	}
	w := New(s, reg, Options{
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		Debounce:           20 * time.Millisecond,
		PollInterval:       pollInterval,
		RootDetectInterval: -1,
	})
	return w, s, database
}

// seedCursors inserts parse_cursors rows in one transaction.
func seedCursors(t *testing.T, database *sql.DB, rows []store.CursorEntry) {
	t.Helper()
	ctx := context.Background()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO parse_cursors (source_file, byte_offset, last_parsed) VALUES (?, ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.SourceFile, r.ByteOffset, r.LastParsed.UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// fakeInfo is the fs.FileInfo the stat seam returns.
type fakeInfo struct {
	size int64
	mod  time.Time
}

func (f fakeInfo) Name() string       { return "" }
func (f fakeInfo) Size() int64        { return f.size }
func (f fakeInfo) Mode() fs.FileMode  { return 0o600 }
func (f fakeInfo) ModTime() time.Time { return f.mod }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

// statCounter fakes the poller's stat seam: every path stats as a file
// whose size equals its seeded cursor (so nothing is reprocessed) and
// whose last write is long past, and every call is counted.
type statCounter struct {
	mu      sync.Mutex
	sizes   map[string]int64
	mod     time.Time
	perPath map[string]int
	total   int
	// onStat, when set, runs on every call (a test advances its clock).
	onStat func()
}

func newStatCounter(rows []store.CursorEntry, mod time.Time) *statCounter {
	c := &statCounter{sizes: map[string]int64{}, mod: mod, perPath: map[string]int{}}
	for _, r := range rows {
		c.sizes[r.SourceFile] = r.ByteOffset
	}
	return c
}

func (c *statCounter) stat(path string) (fs.FileInfo, error) {
	c.mu.Lock()
	c.perPath[path]++
	c.total++
	size, ok := c.sizes[path]
	onStat := c.onStat
	c.mu.Unlock()
	if onStat != nil {
		onStat()
	}
	if !ok {
		return nil, fs.ErrNotExist
	}
	return fakeInfo{size: size, mod: c.mod}, nil
}

// reset returns and clears the counts.
func (c *statCounter) reset() (total int, perPath map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total, perPath = c.total, c.perPath
	c.total, c.perPath = 0, map[string]int{}
	return total, perPath
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// pollRows builds n rows under root, parsed at lastParsed.
func pollRows(root, prefix string, n int, lastParsed time.Time) []store.CursorEntry {
	out := make([]store.CursorEntry, n)
	for i := range out {
		out[i] = store.CursorEntry{
			SourceFile: filepath.Join(root, fmt.Sprintf("%s%05d.jsonl", prefix, i)),
			ByteOffset: int64(100 + i),
			LastParsed: lastParsed,
		}
	}
	return out
}

// newPolledWatcher seeds hot and cold rows and wires the stat counter and
// a fake clock at the time they were seeded against.
func newPolledWatcher(t *testing.T, nHot, nCold int) (*Watcher, *statCounter, *fakeClock, []store.CursorEntry, []store.CursorEntry) {
	t.Helper()
	w, _, database := pollFixture(t, 2*time.Second)
	clk := &fakeClock{t: time.Date(2026, 12, 10, 13, 47, 0, 0, time.UTC)}
	root := t.TempDir()
	hot := pollRows(root, "hot", nHot, clk.Now().Add(-5*time.Minute))
	cold := pollRows(root, "cold", nCold, clk.Now().Add(-48*time.Hour))
	seedCursors(t, database, append(append([]store.CursorEntry(nil), hot...), cold...))
	sc := newStatCounter(append(append([]store.CursorEntry(nil), hot...), cold...), clk.Now().Add(-48*time.Hour))
	w.pollStat = sc.stat
	w.clock = clk.Now
	return w, sc, clk, hot, cold
}

// TestPollChecksHotFileEveryTick pins that a file parsed shortly before
// the start is stat'ed on every tick, while the cold ones are not.
func TestPollChecksHotFileEveryTick(t *testing.T) {
	t.Parallel()
	w, sc, clk, hot, cold := newPolledWatcher(t, 1, 300)
	ctx := context.Background()
	const ticks = 10
	for k := 0; k < ticks; k++ {
		if err := w.pollCursors(ctx); err != nil {
			t.Fatal(err)
		}
		clk.Advance(2 * time.Second)
	}
	_, per := sc.reset()
	if per[hot[0].SourceFile] != ticks {
		t.Errorf("hot file stat'ed %d times in %d ticks, want every tick", per[hot[0].SourceFile], ticks)
	}
	for _, c := range cold {
		if per[c.SourceFile] > 1 {
			t.Fatalf("cold file %s stat'ed %d times in %d ticks, want at most once", c.SourceFile, per[c.SourceFile], ticks)
		}
	}
}

// TestPollChecksColdFileWithinSweep pins the sweep bound end to end: every
// cold file is stat'ed within one sweep of ticks.
func TestPollChecksColdFileWithinSweep(t *testing.T) {
	t.Parallel()
	w, sc, clk, _, cold := newPolledWatcher(t, 0, 300)
	ctx := context.Background()
	ticks := int(pollColdSweep / (2 * time.Second))
	for k := 0; k < ticks; k++ {
		if err := w.pollCursors(ctx); err != nil {
			t.Fatal(err)
		}
		clk.Advance(2 * time.Second)
	}
	_, per := sc.reset()
	for _, c := range cold {
		if per[c.SourceFile] < 1 {
			t.Errorf("cold file %s never stat'ed within the %v sweep", filepath.Base(c.SourceFile), pollColdSweep)
		}
	}
}

// TestPollBoundedStatsPerTick is the bounded-load test: with about 6,000
// known cursor files, the stats per tick are the hot files plus
// ceil(cold x tick / sweep), not one per file. The old poller stat'ed all
// 6,005 on every tick.
func TestPollBoundedStatsPerTick(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		hot, cold  int
		wantPerTic int
	}{
		// 5 hot + ceil(6000 x 2 / 30) = 5 + 400.
		{"6,000 idle files and 5 active", 5, 6000, 405},
		// All parsed within the hour before start: the hot cap holds
		// (256) and the rest rotate: 256 + ceil(5744 x 2 / 30) = 256 + 383.
		{"6,000 files all parsed in the last hour", 6000, 0, 256 + 383},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, sc, clk, _, _ := newPolledWatcher(t, tc.hot, tc.cold)
			ctx := context.Background()
			for k := 0; k < 3; k++ {
				if err := w.pollCursors(ctx); err != nil {
					t.Fatal(err)
				}
				total, _ := sc.reset()
				t.Logf("tick %d: %d known files, %d stats", k+1, tc.hot+tc.cold, total)
				if total != tc.wantPerTic {
					t.Errorf("tick %d: %d stats, want %d", k+1, total, tc.wantPerTic)
				}
				clk.Advance(2 * time.Second)
			}
		})
	}
}

// watermarkStub is an adapter whose cursor is a row id, not a byte count
// (a SQLite watermark store such as goose's sessions.db). Its parse reads
// nothing and keeps the watermark where it is.
type watermarkStub struct {
	root   string
	mu     sync.Mutex
	parses int
}

func (w *watermarkStub) Name() string                { return "wm" }
func (w *watermarkStub) WatchPaths() []string        { return []string{w.root} }
func (w *watermarkStub) IsSessionFile(p string) bool { return strings.HasSuffix(p, ".db") }
func (w *watermarkStub) ParseSessionFile(_ context.Context, _ string, off int64) (adapter.ParseResult, error) {
	w.mu.Lock()
	w.parses++
	w.mu.Unlock()
	return adapter.ParseResult{NewOffset: off}, nil
}

func (w *watermarkStub) CursorSemanticsFor(string) adapter.FileCursorSemantics {
	return adapter.FileCursorSemantics{Kind: adapter.CursorWatermark}
}

func (w *watermarkStub) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.parses
}

// TestPollWatermarkStoreIsReparsedWhenItsFilesChange pins the poll promise
// for a watermark store (its only live path: fsnotify ignores the -wal
// writes), once the poller has met it, long after its last activity and
// among hundreds of idle files: it is stat'ed on every tick; while its own
// files are unchanged it is re-parsed at least once per cold sweep; and a
// write to its -wal is re-parsed on that same tick, after which it is
// re-parsed on every tick through the quiet period (steadyidle.go).
func TestPollWatermarkStoreIsReparsedWhenItsFilesChange(t *testing.T) {
	t.Parallel()
	wm := &watermarkStub{root: t.TempDir()}
	w, _, database := pollFixture(t, 2*time.Second, wm)
	clk := &fakeClock{t: time.Date(2026, 12, 10, 13, 47, 0, 0, time.UTC)}
	storeRow := store.CursorEntry{SourceFile: filepath.Join(wm.root, "sessions.db"), ByteOffset: 41, LastParsed: clk.Now().Add(-48 * time.Hour)}
	wal := storeRow.SourceFile + "-wal"
	cold := pollRows(t.TempDir(), "cold", 300, clk.Now().Add(-48*time.Hour))
	seedCursors(t, database, append([]store.CursorEntry{storeRow}, cold...))
	sc := newStatCounter(cold, clk.Now().Add(-48*time.Hour))
	sc.sizes[storeRow.SourceFile] = 8192 // bytes, never the row-id cursor
	sc.sizes[wal] = 4096
	w.pollStat = sc.stat
	w.clock = clk.Now
	ctx := context.Background()
	tick := func() {
		t.Helper()
		if err := w.pollCursors(ctx); err != nil {
			t.Fatal(err)
		}
		clk.Advance(2 * time.Second)
	}

	// Met by the cold rotation within one sweep.
	ticks := int(pollColdSweep / (2 * time.Second))
	for k := 0; k < ticks && wm.count() == 0; k++ {
		tick()
	}
	if wm.count() == 0 {
		t.Fatal("the watermark store was never checked within a sweep")
	}

	// Long after any activity, with its files unchanged: stat'ed on every
	// tick, re-parsed at least once per cold sweep.
	clk.Advance(2 * pollHotQuiet)
	before := wm.count()
	sc.reset()
	idle := 2 * ticks
	for k := 0; k < idle; k++ {
		tick()
	}
	if got := wm.count() - before; got < 2 || got > idle/2 {
		t.Errorf("idle unchanged store re-parsed %d times in %d ticks, want once per cold sweep (2 or 3)", got, idle)
	}
	if _, per := sc.reset(); per[storeRow.SourceFile] != idle || per[wal] != idle {
		t.Errorf("idle store stat'ed %d times (-wal %d) in %d ticks, want every tick", per[storeRow.SourceFile], per[wal], idle)
	}

	// A write to its -wal is re-parsed on the very next tick, and the store
	// is re-parsed on every tick after it.
	for k := 0; k < 3; k++ {
		tick() // leave the last idle re-parse behind
	}
	sc.mu.Lock()
	sc.sizes[wal] += 4096
	sc.mu.Unlock()
	before = wm.count()
	tick()
	if got := wm.count() - before; got != 1 {
		t.Fatalf("a -wal write was re-parsed %d times on the next tick, want 1", got)
	}
	before = wm.count()
	const after = 10
	for k := 0; k < after; k++ {
		tick()
	}
	if got := wm.count() - before; got != after {
		t.Errorf("store re-parsed %d times in %d ticks after a write, want every tick", got, after)
	}
}

// TestPollSlowPassLogsOnce pins the slow-pass line: logged when a pass runs
// longer than the poll interval, with the number of files checked, and
// rate-limited.
func TestPollSlowPassLogsOnce(t *testing.T) {
	t.Parallel()
	w, sc, clk, _, _ := newPolledWatcher(t, 0, 300)
	rec := &lineLogger{}
	w.logger = rec
	// Each stat "takes" 1 s on the fake clock: 20 stats a tick > 2 s.
	sc.onStat = func() { clk.Advance(time.Second) }
	ctx := context.Background()
	for k := 0; k < 3; k++ {
		if err := w.pollCursors(ctx); err != nil {
			t.Fatal(err)
		}
	}
	lines := rec.matching("pass took longer than the poll interval")
	if len(lines) != 1 {
		t.Fatalf("slow-pass lines = %d, want 1 (rate-limited): %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "checked=20") {
		t.Errorf("slow-pass line lacks the checked count: %s", lines[0])
	}
	// Past the rate limit, the next slow pass logs again.
	clk.Advance(pollSlowLogEvery)
	if err := w.pollCursors(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.matching("pass took longer than the poll interval")); n != 2 {
		t.Errorf("slow-pass lines after the rate limit = %d, want 2", n)
	}
}

// lineLogger keeps every line, at any level, as "msg k=v k=v".
type lineLogger struct {
	mu    sync.Mutex
	lines []string
}

func (r *lineLogger) add(msg string, args ...any) {
	var b strings.Builder
	b.WriteString(msg)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(&b, " %v=%v", args[i], args[i+1])
	}
	r.mu.Lock()
	r.lines = append(r.lines, b.String())
	r.mu.Unlock()
}

func (r *lineLogger) Debug(msg string, args ...any) { r.add(msg, args...) }
func (r *lineLogger) Info(msg string, args ...any)  { r.add(msg, args...) }
func (r *lineLogger) Warn(msg string, args ...any)  { r.add(msg, args...) }
func (r *lineLogger) Error(msg string, args ...any) { r.add(msg, args...) }

func (r *lineLogger) matching(sub string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range r.lines {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// journalCount counts the parses of one file in an orderAdapter journal.
func journalCount(j *parseJournal, entry string) int {
	n := 0
	for _, e := range j.snapshot() {
		if e == entry {
			n++
		}
	}
	return n
}

// TestDiscoveryFindsNewFileWithoutFullScan pins discovery's contract: its
// first walk only records what is there, and a session file created after
// it is ingested by the next walk, while no existing file is parsed (so no
// full scan ran).
func TestDiscoveryFindsNewFileWithoutFullScan(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	writeFiles(t, a.root, a.ext, 3)
	w, s, _ := pollFixture(t, 0, a)
	ctx := context.Background()

	if n := w.discoverOnce(ctx); n != 0 {
		t.Fatalf("first walk ingested %d files, want 0 (it only records)", n)
	}
	if got := j.snapshot(); len(got) != 0 {
		t.Fatalf("first walk parsed %v", got)
	}
	fresh := filepath.Join(a.root, "new.x")
	if err := os.WriteFile(fresh, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := w.discoverOnce(ctx); n != 1 {
		t.Fatalf("second walk ingested %d files, want 1", n)
	}
	if got := j.snapshot(); len(got) != 1 || got[0] != "aaa/new.x" {
		t.Fatalf("parses = %v, want only aaa/new.x", got)
	}
	if off, _ := s.GetCursor(ctx, fresh); off != int64(len("line\n")) {
		t.Errorf("new file's cursor = %d, want %d", off, len("line\n"))
	}
	if !w.poll.tracked(fresh) {
		t.Error("discovered file is not tracked by the poll planner")
	}
	// The next walk does not ingest it again.
	if n := w.discoverOnce(ctx); n != 0 {
		t.Errorf("third walk ingested %d files, want 0", n)
	}
}

// TestDiscoveryLoopRunsOnWallClock pins that discovery runs on its own
// timer: with the poll tick and the full scan both an hour away, a new
// file is still ingested within moments, and nothing else is parsed.
func TestDiscoveryLoopRunsOnWallClock(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	writeFiles(t, a.root, a.ext, 3)
	w, s, _ := pollFixture(t, time.Hour, a)
	w.discoverEvery = 20 * time.Millisecond
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	// The first walk, before the loop, so the file below is new to it.
	w.discoverOnce(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPoller(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	fresh := filepath.Join(a.root, "new.x")
	if err := os.WriteFile(fresh, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		off, _ := s.GetCursor(ctx, fresh)
		return off == int64(len("line\n"))
	}, "discovery never ingested the new file")
	for _, e := range j.snapshot() {
		if e != "aaa/new.x" {
			t.Errorf("an existing file was parsed (%s): a full scan or a poll ran", e)
		}
	}
}

// TestDiscoveredEmptyFileIsPolledUntilWritten pins the common shape of a
// new session file: created empty, written a moment later. Discovery finds
// it while it is empty (its parse writes no cursor row), and the poller,
// which tracks it as discovered, ingests the write on its next tick
// without another walk or a full scan.
func TestDiscoveredEmptyFileIsPolledUntilWritten(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	w, s, _ := pollFixture(t, 20*time.Millisecond, a)
	w.discoverEvery = time.Hour
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	w.discoverOnce(ctx)
	empty := filepath.Join(a.root, "empty.x")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := w.discoverOnce(ctx); n != 1 {
		t.Fatalf("discovery ingested %d files, want the empty one", n)
	}
	if cursors, _ := s.ListCursors(ctx); len(cursors) != 0 {
		t.Fatalf("an empty file got a cursor row: %+v", cursors)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPoller(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	if err := os.WriteFile(empty, []byte("line\nline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		off, _ := s.GetCursor(ctx, empty)
		return off == int64(len("line\nline\n"))
	}, "the poller never ingested the discovered file's first write")
}

// twoRootAdapter is an orderAdapter with a second watch root.
type twoRootAdapter struct {
	orderAdapter
	second string
}

func (a *twoRootAdapter) WatchPaths() []string { return []string{a.root, a.second} }

// TestDiscoveryHandsAppearedRootFilesToPoller pins the first walk of a
// root that appeared after the previous walk (review round 2, M1 case A):
// discovery does not ingest its files itself, but hands every one to the
// poll planner, and the next poll pass ingests them. Nothing else would:
// applyDetectedRoots records an absent root as watched, so the root gets
// no hot-add walk when it appears. A file created in it after that is new
// and ingested by discovery, as anywhere else.
func TestDiscoveryHandsAppearedRootFilesToPoller(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &twoRootAdapter{
		orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j},
		second:       filepath.Join(t.TempDir(), "later"),
	}
	w, s, _ := pollFixture(t, 0, a)
	ctx := context.Background()
	w.discoverOnce(ctx)
	if err := os.MkdirAll(a.second, 0o700); err != nil {
		t.Fatal(err)
	}
	files := writeFiles(t, a.second, a.ext, 2)
	if n := w.discoverOnce(ctx); n != 0 {
		t.Fatalf("the appeared root's first walk ingested %d files itself, want 0", n)
	}
	for _, f := range files {
		if !w.poll.tracked(f) {
			t.Fatalf("%s in the appeared root is not tracked by the poll planner", filepath.Base(f))
		}
	}
	if err := w.pollCursors(ctx); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if off, _ := s.GetCursor(ctx, f); off != int64(len("line\n")) {
			t.Errorf("%s: cursor %d after one poll pass, want %d", filepath.Base(f), off, len("line\n"))
		}
	}
	if err := os.WriteFile(filepath.Join(a.second, "new.x"), []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := w.discoverOnce(ctx); n != 1 {
		t.Fatalf("walk after the root appeared ingested %d files, want 1", n)
	}
	if got := journalCount(j, "aaa/new.x"); got != 1 {
		t.Errorf("new.x parsed %d times, want 1", got)
	}
}

// TestDiscoveryHandsUntrackedFilesOnceScanDone pins the other half of M1
// (case B): a session file that was already there at start and has no
// cursor row after the initial scan (an empty file, a store with no
// captured rows yet) is handed to the poll planner once a full scan has
// returned, not before (the scan owns those files while it runs), and only
// files nothing tracks are handed over.
func TestDiscoveryHandsUntrackedFilesOnceScanDone(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	w, s, _ := pollFixture(t, 0, a)
	ctx := context.Background()
	empty := filepath.Join(a.root, "empty.x")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rowed := filepath.Join(a.root, "rowed.x")
	if err := os.WriteFile(rowed, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCursor(ctx, rowed, int64(len("line\n"))); err != nil {
		t.Fatal(err)
	}
	if err := w.pollCursors(ctx); err != nil { // the planner loads the row
		t.Fatal(err)
	}
	w.discoverOnce(ctx)
	w.discoverOnce(ctx)
	if w.poll.tracked(empty) {
		t.Fatal("a file was handed over while the initial scan may still be running")
	}
	w.fullScanDone.Store(true)
	if n := w.discoverOnce(ctx); n != 0 {
		t.Fatalf("discovery ingested %d files itself, want 0", n)
	}
	if !w.poll.tracked(empty) {
		t.Fatal("the untracked file was not handed to the poll planner after the scan")
	}
	// Written later, with no fsnotify event and no new walk: the poller
	// picks it up.
	if err := os.WriteFile(empty, []byte("line\nline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.pollCursors(ctx); err != nil {
		t.Fatal(err)
	}
	if off, _ := s.GetCursor(ctx, empty); off != int64(len("line\nline\n")) {
		t.Errorf("cursor %d after the poll, want %d", off, len("line\nline\n"))
	}
	if got := journalCount(j, "aaa/rowed.x"); got != 0 {
		t.Errorf("the file with a cursor row was parsed %d times, want 0", got)
	}
}

// TestReviewAppearedSecondRootIsIngested is the round-2 review's repro of
// M1 case A, end to end through Watch: an adapter already detected through
// its first root has a second root that does not exist at start (a
// Windows home's .codex/sessions, the Codex Desktop store). The root
// detector records the absent root as watched, so when the root appears,
// populated in one rename (no fsnotify event for the file), no hot-add walk
// runs. Its file must still be ingested within seconds, long before the
// safety-net scan (an hour away here). The base caught it with the full
// scan on every 15th tick; the first cut of this lane did not.
func TestReviewAppearedSecondRootIsIngested(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	home := t.TempDir()
	a := &twoRootAdapter{
		orderAdapter: orderAdapter{name: "aaa", root: filepath.Join(home, "first"), ext: ".x", journal: j},
		second:       filepath.Join(home, "second"),
	}
	if err := os.MkdirAll(a.root, 0o700); err != nil {
		t.Fatal(err)
	}
	firstFiles := writeFiles(t, a.root, a.ext, 1)
	w, s, _ := pollFixture(t, 20*time.Millisecond, a)
	w.rootDetectInterval = 20 * time.Millisecond
	w.discoverEvery = 50 * time.Millisecond
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Watch(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	waitFor(t, 5*time.Second, func() bool {
		off, _ := s.GetCursor(ctx, firstFiles[0])
		return off == int64(len("line\n"))
	}, "the first root's file was never ingested")
	waitFor(t, 5*time.Second, func() bool {
		_, ok := w.snapshotByRoot()[a.second]
		return ok
	}, "the absent second root was never registered")
	time.Sleep(300 * time.Millisecond)

	staging := filepath.Join(home, "staging")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "new.x"), []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staging, a.second); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(a.second, "new.x")
	waitFor(t, 8*time.Second, func() bool {
		off, _ := s.GetCursor(ctx, target)
		return off == int64(len("line\n"))
	}, "the file in the appeared root was never ingested")
}

// rowStore is a watermark adapter (a SQLite store such as opencode's or
// goose's): its cursor is a row id, and a parse reports how many rows the
// store holds, which the test sets without touching the file (the first
// rows of a real store go to the -wal file, which fsnotify ignores).
type rowStore struct {
	root   string
	rows   atomic.Int64
	parses atomic.Int64
}

func (r *rowStore) Name() string                { return "rows" }
func (r *rowStore) WatchPaths() []string        { return []string{r.root} }
func (r *rowStore) IsSessionFile(p string) bool { return strings.HasSuffix(p, ".db") }

func (r *rowStore) ParseSessionFile(_ context.Context, _ string, off int64) (adapter.ParseResult, error) {
	r.parses.Add(1)
	if n := r.rows.Load(); n > off {
		return adapter.ParseResult{NewOffset: n}, nil
	}
	return adapter.ParseResult{NewOffset: off}, nil
}

func (r *rowStore) CursorSemanticsFor(string) adapter.FileCursorSemantics {
	return adapter.FileCursorSemantics{Kind: adapter.CursorWatermark}
}

// TestReviewZeroRowStoreFirstRowsPickedUp is the round-2 review's repro of
// M1 case B, end to end through Watch: a store that exists at start with
// no captured rows gets no cursor row from the initial scan, so before the
// fix the poller never looked at it and its first rows waited for the
// safety-net scan (an hour away here). After the scan, discovery hands it
// to the poller, which re-parses it like any watermark store.
func TestReviewZeroRowStoreFirstRowsPickedUp(t *testing.T) {
	t.Parallel()
	rs := &rowStore{root: t.TempDir()}
	dbPath := filepath.Join(rs.root, "sessions.db")
	if err := os.WriteFile(dbPath, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	w, s, _ := pollFixture(t, 20*time.Millisecond, rs)
	w.discoverEvery = 50 * time.Millisecond
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Watch(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	waitFor(t, 5*time.Second, func() bool { return rs.parses.Load() > 0 }, "the store was never parsed")
	time.Sleep(500 * time.Millisecond)
	if off, _ := s.GetCursor(ctx, dbPath); off != 0 {
		t.Fatalf("cursor %d before any rows, want 0", off)
	}
	rs.rows.Store(7)
	waitFor(t, 8*time.Second, func() bool {
		off, _ := s.GetCursor(ctx, dbPath)
		return off == 7
	}, "the store's first rows were never picked up")
}

// TestDiscoverySkipsFilesWithCursorRows pins the "missing from
// parse_cursors" rule: a new file another path already ingested (it has a
// row the planner loaded) is not parsed again by discovery.
func TestDiscoverySkipsFilesWithCursorRows(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	w, s, _ := pollFixture(t, 0, a)
	ctx := context.Background()
	w.discoverOnce(ctx)
	p := filepath.Join(a.root, "known.x")
	if err := os.WriteFile(p, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCursor(ctx, p, int64(len("line\n"))); err != nil {
		t.Fatal(err)
	}
	if err := w.pollCursors(ctx); err != nil { // the planner loads the row
		t.Fatal(err)
	}
	if n := w.discoverOnce(ctx); n != 0 {
		t.Errorf("discovery ingested %d files, want 0 (the file has a cursor row)", n)
	}
	if got := j.snapshot(); len(got) != 0 {
		t.Errorf("parses = %v, want none", got)
	}
}

// TestSafetyScanRunsOnWallClock pins that the full scan runs on its own
// wall-clock period, not on a count of poll ticks: with the tick an hour
// away it still runs, repeatedly. Only a full scan parses a file whose
// cursor already equals its size, so the parses of that file count the
// scans.
func TestSafetyScanRunsOnWallClock(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	files := writeFiles(t, a.root, a.ext, 1)
	w, s, _ := pollFixture(t, time.Hour, a)
	w.discoverEvery = time.Hour
	w.fullScanEvery = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.SetCursor(ctx, files[0], int64(len("line\n"))); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPoller(ctx)
	}()
	waitFor(t, 5*time.Second, func() bool {
		return journalCount(j, "aaa/f000.x") >= 3
	}, "fewer than three safety-net full scans ran")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runPoller did not return after cancel")
	}
}

// TestPollTicksRunNoFullScan pins that the poll ticks themselves never run
// a full scan (review round 2, S2): the old every-15th-tick scan must not
// come back beside the wall-clock safety net. Many ticks run with the
// safety scan and discovery an hour away, and the one known file, whose
// cursor equals its size, is never parsed: only a full scan would parse it.
func TestPollTicksRunNoFullScan(t *testing.T) {
	t.Parallel()
	j := &parseJournal{}
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: j}
	files := writeFiles(t, a.root, a.ext, 1)
	w, s, _ := pollFixture(t, 2*time.Millisecond, a)
	w.discoverEvery = time.Hour
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.SetCursor(ctx, files[0], int64(len("line\n"))); err != nil {
		t.Fatal(err)
	}
	var stats atomic.Int64
	w.pollStat = func(path string) (fs.FileInfo, error) {
		if path == files[0] {
			stats.Add(1)
		}
		return osStat(path)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPoller(ctx)
	}()
	// The file is checked once a pass: 45 checks are at least 45 ticks,
	// three times the old scan's period.
	waitFor(t, 10*time.Second, func() bool { return stats.Load() >= 45 }, "the poller ran fewer than 45 passes")
	cancel()
	<-done
	if n := journalCount(j, "aaa/f000.x"); n != 0 {
		t.Errorf("the known file was parsed %d times over %d poll passes: a full scan ran on the tick", n, stats.Load())
	}
}

// blockWalkAdapter is an orderAdapter whose directory walk stops inside
// IsSessionFile on the entry named blockName until release is closed.
type blockWalkAdapter struct {
	orderAdapter
	blockName string
	reached   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (b *blockWalkAdapter) IsSessionFile(p string) bool {
	if filepath.Base(p) == b.blockName {
		b.once.Do(func() {
			close(b.reached)
			<-b.release
		})
	}
	return b.orderAdapter.IsSessionFile(p)
}

// TestRunPollerJoinsItsLoops pins the T-553 join for the poller's side
// loops (review round 2, S2): runPoller must not return while its
// discovery walk is still running, so no walk outlives Watch and holds the
// watcher's database after the daemon closes it.
func TestRunPollerJoinsItsLoops(t *testing.T) {
	t.Parallel()
	a := &blockWalkAdapter{
		orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}},
		blockName:    "block.x",
		reached:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	if err := os.WriteFile(filepath.Join(a.root, "block.x"), []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var releaseOnce sync.Once
	releaseWalk := func() { releaseOnce.Do(func() { close(a.release) }) }
	t.Cleanup(releaseWalk)
	w, _, _ := pollFixture(t, time.Hour, a)
	w.discoverEvery = time.Hour
	w.fullScanEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPoller(ctx)
	}()
	select {
	case <-a.reached:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("the discovery walk never started")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("runPoller returned while its discovery walk was still running")
	case <-time.After(200 * time.Millisecond):
	}
	releaseWalk()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runPoller did not return once the walk finished")
	}
}

// TestSafetyScanRegistersNewRoots pins that the safety-net scan hot-adds
// the roots that appeared since Watch started before it walks (review
// round 2, S2): with the root detector off and no RefreshRoots, a tool
// installed mid-daemon is registered for fsnotify only by it.
func TestSafetyScanRegistersNewRoots(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	early := &orderAdapter{name: "aaa", root: filepath.Join(home, "early"), ext: ".x", journal: &parseJournal{}}
	late := &orderAdapter{name: "bbb", root: filepath.Join(home, "late"), ext: ".y", journal: &parseJournal{}}
	if err := os.MkdirAll(early.root, 0o700); err != nil {
		t.Fatal(err)
	}
	w, _, _ := pollFixture(t, 20*time.Millisecond, early, late)
	w.discoverEvery = time.Hour
	w.fullScanEvery = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Watch(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	waitFor(t, 5*time.Second, func() bool {
		_, ok := w.snapshotByRoot()[early.root]
		return ok
	}, "Watch never registered the root that existed at start")
	if _, ok := w.snapshotByRoot()[late.root]; ok {
		t.Fatal("the late tool's root was registered before it existed")
	}
	if err := os.MkdirAll(late.root, 0o700); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		_, ok := w.snapshotByRoot()[late.root]
		return ok
	}, "the safety-net scan never registered the root that appeared")
}

// checkCountAdapter is an orderAdapter that counts IsSessionFile calls per
// base name: the check that, for Codex and a relocated Claude Code, re-
// resolved every watch root (an os.Stat and an EvalSymlinks each) per call.
type checkCountAdapter struct {
	orderAdapter
	mu     sync.Mutex
	checks map[string]int
}

func (c *checkCountAdapter) IsSessionFile(p string) bool {
	c.mu.Lock()
	if c.checks == nil {
		c.checks = map[string]int{}
	}
	c.checks[filepath.Base(p)]++
	c.mu.Unlock()
	return c.orderAdapter.IsSessionFile(p)
}

// takeChecks returns the counts since the last call and starts afresh.
func (c *checkCountAdapter) takeChecks() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.checks
	c.checks = nil
	if out == nil {
		out = map[string]int{}
	}
	return out
}

// TestDiscoveryChecksOnlyNewPaths pins review round 3, S3: a discovery
// walk runs the adapter's session-file check only on a path its previous
// walk of the root did not record. On DrvFs with CLAUDE_CONFIG_DIR set,
// checking all of them every 10 s made one walk take 27 to 68 s and held a
// new Codex rollout back 52 s. The first walk checks each file once; a walk
// of the same files checks none of them; a new file is checked once; a
// file that is not a session file is never recorded, so it is checked on
// each walk (one cheap check, not one per known file).
func TestDiscoveryChecksOnlyNewPaths(t *testing.T) {
	t.Parallel()
	a := &checkCountAdapter{orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}}
	const known = 50
	writeFiles(t, a.root, ".x", known)
	if err := os.WriteFile(filepath.Join(a.root, "notes.txt"), []byte("not a session\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, _, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()

	w.discoverOnce(ctx)
	first := a.takeChecks()
	if len(first) != known+1 {
		t.Fatalf("first walk checked %d paths, want each of the %d once", len(first), known+1)
	}
	for name, n := range first {
		if n != 1 {
			t.Errorf("first walk checked %s %d times, want once", name, n)
		}
	}

	w.discoverOnce(ctx)
	if got, want := a.takeChecks(), map[string]int{"notes.txt": 1}; !maps.Equal(got, want) {
		t.Fatalf("second walk of %d known files checked %v, want only the stray file: %v", known, got, want)
	}

	if err := os.WriteFile(filepath.Join(a.root, "new.x"), []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := w.discoverOnce(ctx); got != 1 {
		t.Fatalf("walk after a new file ingested %d files, want 1", got)
	}
	if got, want := a.takeChecks(), map[string]int{"new.x": 1, "notes.txt": 1}; !maps.Equal(got, want) {
		t.Fatalf("walk after a new file checked %v, want the new file once: %v", got, want)
	}

	w.discoverOnce(ctx)
	if got, want := a.takeChecks(), map[string]int{"notes.txt": 1}; !maps.Equal(got, want) {
		t.Fatalf("walk after the new file was recorded checked %v, want %v", got, want)
	}
}

// matcherCountAdapter implements adapter.SessionFileMatcher and counts how
// often a matcher is made, how often it is asked, and how often the
// per-call IsSessionFile is asked.
type matcherCountAdapter struct {
	orderAdapter
	makes   atomic.Int64
	matched atomic.Int64
	direct  atomic.Int64
}

func (m *matcherCountAdapter) IsSessionFile(p string) bool {
	m.direct.Add(1)
	return m.orderAdapter.IsSessionFile(p)
}

func (m *matcherCountAdapter) SessionFileMatcher() func(string) bool {
	m.makes.Add(1)
	return func(p string) bool {
		m.matched.Add(1)
		return m.orderAdapter.IsSessionFile(p)
	}
}

// TestWalksResolveAdapterMatcherOncePerRoot pins the other half of S3:
// every walk (the scans and discovery) tests its files with the matcher an
// adapter offers, made once for the walk of a root, so an adapter whose
// IsSessionFile resolves its roots per call resolves them once a walk.
func TestWalksResolveAdapterMatcherOncePerRoot(t *testing.T) {
	t.Parallel()
	a := &matcherCountAdapter{orderAdapter: orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}}
	const files = 30
	writeFiles(t, a.root, ".x", files)
	w, _, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()

	walks := []struct {
		name string
		run  func()
	}{
		{"full scan", func() {
			if _, err := w.Scan(ctx); err != nil {
				t.Fatal(err)
			}
		}},
		{"first discovery walk", func() { w.discoverOnce(ctx) }},
	}
	for _, walk := range walks {
		makes, matched := a.makes.Load(), a.matched.Load()
		walk.run()
		if got := a.makes.Load() - makes; got != 1 {
			t.Errorf("%s made %d matchers for one root, want 1", walk.name, got)
		}
		if got := a.matched.Load() - matched; got != files {
			t.Errorf("%s asked the matcher %d times, want once per file (%d)", walk.name, got, files)
		}
	}
	if got := a.direct.Load(); got != 0 {
		t.Errorf("walks called IsSessionFile %d times, want 0: the matcher stands in for it", got)
	}
}

// TestDroppedScanTriggerDoesNotMarkScanDone pins review round 3, N7: only a
// full scan that ran sets fullScanDone. A trigger dropped because another
// scan holds the gate leaves it unset, so discovery does not hand files to
// the poller as though a scan had already gone over them.
func TestDroppedScanTriggerDoesNotMarkScanDone(t *testing.T) {
	t.Parallel()
	a := &orderAdapter{name: "aaa", root: t.TempDir(), ext: ".x", journal: &parseJournal{}}
	w, _, _ := pollFixture(t, time.Hour, a)
	ctx := context.Background()

	w.scanGate.Lock()
	w.gatedScan(ctx, "poll")
	if w.fullScanDone.Load() {
		w.scanGate.Unlock()
		t.Fatal("a trigger dropped at a held gate set fullScanDone")
	}
	w.scanGate.Unlock()

	w.gatedScan(ctx, "poll")
	if !w.fullScanDone.Load() {
		t.Fatal("a scan that ran left fullScanDone unset")
	}
}
