package watcher

import (
	"sort"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/store"
)

// Poll planning (lane WATCHER-POLL, v1.49.1).
//
// The cursor poller used to stat EVERY parse_cursors row on every tick. On
// a WSL2 node watching Windows files through /mnt/c (DrvFs, where inotify
// sees nothing a Windows process writes, so the poller is the only live
// path) one stat costs 2 to 4 ms (about 2 ms on an idle host, a p50 of
// 4 ms measured on a loaded one): 6,726 rows took about 13 s a pass against
// a 2 s tick, and a write to an active session waited for the whole pass.
// The planner below picks, per tick, the files worth checking:
//
//   - HOT files every tick: a file with any sign of activity within
//     pollHotQuiet (its cursor moved, a stat saw a recent modification
//     time, discovery just found it, or, at start, it was parsed in the
//     hour before).
//   - STEADY files every tick too: a store whose cursor is not a byte
//     count (a SQLite watermark store: goose, opencode and the like). Its
//     size never equals its cursor, so the poller re-parses it on every
//     check, and that re-parse is its only live path (fsnotify ignores
//     the -wal writes), exactly as before the planner. Hot and steady
//     files share one cap, pollHotMax: the most recently active first,
//     then the steady ones.
//   - FRESH files once, as soon as possible: a cursor row that appeared
//     after the planner's first load (a scan or fsnotify ingested a file
//     the planner had not seen), or a session file discovery handed over
//     because nothing tracked it (markKnown), at most pollFreshMax per
//     tick. A file the full scan first ingests while it is still being
//     written turns hot on its first check instead of waiting for the
//     cold sweep, and a handed-over file is processed on that check when
//     it holds anything.
//   - COLD files by a rotating slice in path order, sized so each one is
//     checked within pollColdSweep, at most pollColdSliceMax per tick.
//
// The planner does no I/O. The poller hands it the cursor rows and the
// time, stats what it returns, and reports each stat back (observe); the
// discovery pass reports the new files it ingested (markDiscovered) and
// the session files it walked that nothing tracks (markKnown).

const (
	// pollHotQuiet is how long a file stays hot after its last sign of
	// activity. A session a person or agent is working in is written every
	// few seconds to minutes; half an hour of silence means it is idle.
	pollHotQuiet = 30 * time.Minute
	// pollStartupHotWindow is the look-back of the planner's first load: a
	// cursor whose last_parsed falls within it is hot at start, so a session
	// that was active just before a daemon restart is checked every tick
	// from the first one.
	pollStartupHotWindow = time.Hour
	// pollColdSweep is the time within which every cold file is checked
	// once while passes keep to the tick: the per-tick cold slice is
	// ceil(cold x tick / sweep). It bounds how long the first write to an
	// idle file waits on a file system fsnotify cannot see (WSL2 over
	// /mnt/c): 6,000 cold files at the 2 s tick cost 400 stats a tick,
	// about 0.8 s at 2 ms a stat and about 1.7 s at the 4 ms DrvFs took on
	// a loaded host. Nothing here makes a pass fit inside the tick. A pass
	// at every cap (256 + 128 + 512 = 896 stats) is about 3.6 s at 4 ms,
	// and one live pass of 463 checks took 2,075 ms. A pass is not cut
	// short: the ticker drops the ticks it overran and the next pass starts
	// when it ends, so an overrun stretches the cadence (every-tick files
	// come round once a pass, the sweep takes sweep x pass / tick), and
	// noteSlowPoll logs it.
	pollColdSweep = 30 * time.Second
	// pollHotMax caps the files checked on every tick (hot and steady) so
	// a burst of activity (thousands of cursors written by a first-run scan
	// within the start window) cannot put the whole corpus back on every
	// tick. Files past the cap are checked with the cold slice.
	pollHotMax = 256
	// pollColdSliceMax caps the cold checks per tick. Up to 7,680 cold
	// files at a 2 s tick (512 x 30 s / 2 s) the sweep holds at
	// pollColdSweep while passes keep to the tick; above it the sweep
	// stretches to cold x tick / 512 instead of the tick's cost growing.
	pollColdSliceMax = 512
	// pollFreshMax caps the first checks of newly appeared cursor rows and
	// handed-over files per tick; the rest wait for the next tick.
	pollFreshMax = 128
	// pollPlanDefaultTick sizes the cold slice when the watcher has no poll
	// interval (a direct pollCursors call with polling off).
	pollPlanDefaultTick = 2 * time.Second
)

// pollTuning holds the planner's limits. The defaults are the constants
// above; tests shrink them.
type pollTuning struct {
	hotQuiet   time.Duration
	startupHot time.Duration
	sweep      time.Duration
	hotMax     int
	coldMax    int
	freshMax   int
}

// defaultPollTuning returns the shipped limits.
func defaultPollTuning() pollTuning {
	return pollTuning{
		hotQuiet:   pollHotQuiet,
		startupHot: pollStartupHotWindow,
		sweep:      pollColdSweep,
		hotMax:     pollHotMax,
		coldMax:    pollColdSliceMax,
		freshMax:   pollFreshMax,
	}
}

// pollClass is the planner's verdict on one file for one tick.
type pollClass uint8

const (
	// pollCold files are checked by the rotating slice.
	pollCold pollClass = iota
	// pollHot files are checked every tick.
	pollHot
	// pollFresh files are checked once, on the next tick with room.
	pollFresh
	// pollSteady files are checked every tick because their cursor is not
	// a byte count, so only a re-parse shows new data.
	pollSteady
)

// String names a class for logs and test output.
func (c pollClass) String() string {
	switch c {
	case pollHot:
		return "hot"
	case pollFresh:
		return "fresh"
	case pollSteady:
		return "steady"
	default:
		return "cold"
	}
}

// pollFile is the planner's state for one tracked path.
type pollFile struct {
	// offset is the cursor offset at the last load; 0 without a row.
	offset int64
	// hasCursor reports whether parse_cursors held a row at the last load.
	hasCursor bool
	// discovered marks a file tracked without a cursor row: one the
	// discovery pass ingested (markDiscovered: an empty new file, or one
	// whose first parse moved nothing) or handed over (markKnown: a
	// session file nothing tracked). It is tracked until the row appears
	// or the file is gone.
	discovered bool
	// activeAt is the latest sign of activity; zero means none seen.
	activeAt time.Time
	// fresh marks a file that appeared after the first load (a cursor row,
	// or a handed-over file) and has not been checked yet.
	fresh bool
	// steady marks a file the poller re-parses on every check (its cursor
	// is not a byte count; markSteady). Sticky while tracked.
	steady bool
	// listed is merge bookkeeping: present in the current cursor list.
	listed bool
	// atCursorAt is when the poller's latest check of this file found its
	// size equal to its cursor offset (noteAtCursor); zero when the latest
	// check found anything else, failed, or the cursor moved since. The
	// safety-net scan reads it (atCursorSince).
	atCursorAt time.Time
}

// pollRule is one row of the classification table, walked top-down; the
// first row that matches decides the file's class for the tick.
type pollRule struct {
	name  string
	class pollClass
	match func(f *pollFile, now time.Time, t pollTuning) bool
}

// pollRules is the classification table.
var pollRules = []pollRule{
	{
		name:  "active within the quiet period",
		class: pollHot,
		match: func(f *pollFile, now time.Time, t pollTuning) bool {
			return !f.activeAt.IsZero() && now.Sub(f.activeAt) < t.hotQuiet
		},
	},
	{
		name:  "cursor is not a byte count (re-parsed on every check)",
		class: pollSteady,
		match: func(f *pollFile, _ time.Time, _ pollTuning) bool { return f.steady },
	},
	{
		name:  "appeared after the first load or handed over, not checked yet",
		class: pollFresh,
		match: func(f *pollFile, _ time.Time, _ pollTuning) bool { return f.fresh },
	},
	{
		name:  "otherwise",
		class: pollCold,
		match: func(*pollFile, time.Time, pollTuning) bool { return true },
	},
}

// classifyPoll walks pollRules for one file.
func classifyPoll(f *pollFile, now time.Time, t pollTuning) pollClass {
	for _, r := range pollRules {
		if r.match(f, now, t) {
			return r.class
		}
	}
	return pollCold
}

// pollTarget is one path the poller stats this tick.
type pollTarget struct {
	Path string
	// Offset is the cursor offset the planner last loaded; 0 for a
	// discovered file with no cursor row.
	Offset int64
	Class  pollClass
}

// pollPlan is one tick's work and the counts behind it.
type pollPlan struct {
	Targets []pollTarget
	// Hot, Steady, Fresh and Cold count the targets of each class.
	Hot, Steady, Fresh, Cold int
	// HotOverflow counts hot and steady files past the cap, checked with
	// the cold slice instead.
	HotOverflow int
	// ColdTotal counts every cold file, checked or not this tick.
	ColdTotal int
	// Tracked counts every file the planner knows.
	Tracked int
}

// pollPlanner is the per-watcher planner state. Its methods are safe for
// concurrent use: the poll loop plans and observes, the discovery loop
// marks the files it found.
type pollPlanner struct {
	mu    sync.Mutex
	tune  pollTuning
	files map[string]*pollFile
	// order is every tracked path, sorted; rebuilt when membership changes.
	order      []string
	orderDirty bool
	// coldAfter is the last path the cold slice checked; the next slice
	// starts after it, so the rotation survives membership changes.
	coldAfter string
	// loaded is set by the first plan; only that load seeds activity from
	// last_parsed.
	loaded bool
}

// newPollPlanner returns an empty planner with the given limits.
func newPollPlanner(t pollTuning) *pollPlanner {
	return &pollPlanner{tune: t, files: map[string]*pollFile{}}
}

// plan merges the current cursor rows and returns this tick's targets: the
// hot and steady files first, then fresh ones, then the cold slice, each
// group in path order. tick is the poll interval, which sizes the cold slice.
func (p *pollPlanner) plan(now time.Time, tick time.Duration, cursors []store.CursorEntry) pollPlan {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.merge(now, cursors)
	if p.orderDirty {
		p.order = p.order[:0]
		for path := range p.files {
			p.order = append(p.order, path)
		}
		sort.Strings(p.order)
		p.orderDirty = false
	}

	classes := make([]pollClass, len(p.order))
	var every []int // hot and steady: checked on every tick
	for i, path := range p.order {
		classes[i] = classifyPoll(p.files[path], now, p.tune)
		if classes[i] == pollHot || classes[i] == pollSteady {
			every = append(every, i)
		}
	}
	plan := pollPlan{Tracked: len(p.order)}
	if len(every) > p.tune.hotMax {
		// Keep the active files, most recent first, then the steady ones;
		// the rest join the cold rotation.
		sort.SliceStable(every, func(a, b int) bool {
			ca, cb := classes[every[a]], classes[every[b]]
			if ca != cb {
				return ca == pollHot
			}
			if ca == pollSteady {
				return false // keep path order
			}
			return p.files[p.order[every[a]]].activeAt.After(p.files[p.order[every[b]]].activeAt)
		})
		for _, i := range every[p.tune.hotMax:] {
			classes[i] = pollCold
		}
		plan.HotOverflow = len(every) - p.tune.hotMax
		every = every[:p.tune.hotMax]
		sort.Ints(every)
	}
	for _, i := range every {
		plan.Targets = append(plan.Targets, p.target(i, classes[i]))
		if classes[i] == pollHot {
			plan.Hot++
		} else {
			plan.Steady++
		}
	}

	for i, c := range classes {
		switch {
		case c == pollFresh && plan.Fresh < p.tune.freshMax:
			plan.Targets = append(plan.Targets, p.target(i, pollFresh))
			plan.Fresh++
		case c == pollCold:
			plan.ColdTotal++
		}
	}

	slice := coldSliceSize(plan.ColdTotal, tick, p.tune)
	if slice > 0 {
		start := sort.Search(len(p.order), func(i int) bool { return p.order[i] > p.coldAfter })
		for k := 0; k < len(p.order) && plan.Cold < slice; k++ {
			i := (start + k) % len(p.order)
			if classes[i] != pollCold {
				continue
			}
			plan.Targets = append(plan.Targets, p.target(i, pollCold))
			plan.Cold++
			p.coldAfter = p.order[i]
		}
	}
	return plan
}

// target builds the pollTarget for order index i.
func (p *pollPlanner) target(i int, c pollClass) pollTarget {
	path := p.order[i]
	return pollTarget{Path: path, Offset: p.files[path].offset, Class: c}
}

// coldSliceSize is ceil(cold x tick / sweep), at least one while any file
// is cold, at most the tuning's cap.
func coldSliceSize(cold int, tick time.Duration, t pollTuning) int {
	if cold <= 0 {
		return 0
	}
	if tick <= 0 {
		tick = pollPlanDefaultTick
	}
	n := cold
	if t.sweep > 0 {
		n = int((int64(cold)*int64(tick) + int64(t.sweep) - 1) / int64(t.sweep))
	}
	if n < 1 {
		n = 1
	}
	if n > cold {
		n = cold
	}
	if t.coldMax > 0 && n > t.coldMax {
		n = t.coldMax
	}
	return n
}

// merge folds the current cursor rows into the tracked set.
//
//   - A row seen for the first time on the FIRST load is hot when its
//     last_parsed is within the start window, otherwise cold; that holds
//     for a file the planner already tracked without a row, too.
//   - A row seen for the first time on a LATER load is fresh: something
//     ingested a file the planner did not know (a scan, fsnotify), and one
//     early stat tells whether it is still being written.
//   - A file tracked without a row that gains one becomes an ordinary row.
//     Gaining the row is not activity by itself: a file discovery found
//     new is already active from markDiscovered, and for a handed-over one
//     (markKnown, often an old file the poller just caught up) the stats
//     decide.
//   - A known row whose offset changed was just ingested by someone: that
//     is activity.
//   - A tracked path whose row is gone is dropped, unless it is tracked
//     without a row (discovered) and waiting for its first one.
func (p *pollPlanner) merge(now time.Time, cursors []store.CursorEntry) {
	first := !p.loaded
	p.loaded = true
	for _, f := range p.files {
		f.listed = false
	}
	for _, c := range cursors {
		f, ok := p.files[c.SourceFile]
		switch {
		case ok && f.hasCursor:
			if f.offset != c.ByteOffset {
				f.activeAt = now
				f.atCursorAt = time.Time{}
			}
		case first:
			if !ok {
				f = &pollFile{}
				p.files[c.SourceFile] = f
				p.orderDirty = true
			}
			f.fresh = false
			if !c.LastParsed.IsZero() && now.Sub(c.LastParsed) < p.tune.startupHot && now.After(f.activeAt) {
				f.activeAt = now
			}
		case !ok:
			f = &pollFile{fresh: true}
			p.files[c.SourceFile] = f
			p.orderDirty = true
		}
		f.offset, f.hasCursor, f.discovered, f.listed = c.ByteOffset, true, false, true
	}
	for path, f := range p.files {
		if f.listed || f.discovered {
			continue
		}
		delete(p.files, path)
		p.orderDirty = true
	}
}

// observe records one stat the poller made. A modification time within the
// quiet period is activity (clamped to now, so a clock ahead of this one
// cannot keep a file hot for longer). A discovered file with no cursor row
// that no longer exists is dropped; a cursor row's file stays tracked
// while its row does.
func (p *pollPlanner) observe(path string, modTime time.Time, gone bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.files[path]
	if !ok {
		return
	}
	f.fresh = false
	// A new check supersedes the last one's at-cursor finding; the poller
	// records it again (noteAtCursor) when this check found the file at
	// its cursor.
	f.atCursorAt = time.Time{}
	if gone {
		if f.discovered && !f.hasCursor {
			delete(p.files, path)
			p.orderDirty = true
		}
		return
	}
	if modTime.IsZero() {
		return
	}
	if modTime.After(now) {
		modTime = now
	}
	if now.Sub(modTime) < p.tune.hotQuiet && modTime.After(f.activeAt) {
		f.activeAt = modTime
	}
}

// noteAtCursor records that the poller's check at now found path, a regular
// file, with its size equal to offset, the cursor the planner loaded for it:
// nothing past the cursor. It is called after observe for the same check.
func (p *pollPlanner) noteAtCursor(path string, offset int64, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if f, ok := p.files[path]; ok && f.hasCursor && f.offset == offset {
		f.atCursorAt = now
	}
}

// atCursorSince reports whether the poller's latest check of path found it
// at its cursor at or after since, with the cursor past 0 and not moved
// since, on a file the poller does not re-parse on every check (steady). A
// path the planner does not track, or whose latest check failed or found
// anything else, answers false.
func (p *pollPlanner) atCursorSince(path string, since time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.files[path]
	if !ok || !f.hasCursor || f.offset <= 0 || f.steady || f.atCursorAt.IsZero() {
		return false
	}
	return !f.atCursorAt.Before(since)
}

// markDiscovered records that the discovery pass ingested path, a session
// file that appeared since its previous walk: it is hot from now, tracked
// even before (or without) a cursor row.
func (p *pollPlanner) markDiscovered(path string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.files[path]
	if !ok {
		f = &pollFile{discovered: true}
		p.files[path] = f
		p.orderDirty = true
	}
	f.activeAt = now
	f.fresh = false
}

// markKnown starts tracking paths, session files the discovery pass walked
// that nothing tracks and that it did not ingest itself: the files of a
// root that appeared since its previous walk, and, once the initial scan
// has finished, any walked file without a cursor row (a SQLite store with
// no captured rows yet, an empty file, a file the scan failed on). Each is
// tracked without a row and checked once soon (fresh): that check
// processes it when it holds anything, and its modification time decides
// whether it is hot or cold from then on, like any other file. It is not
// made active, so a batch of old files handed over at once cannot crowd
// the every-tick set. A path already tracked is left as it is. It returns
// how many paths it started tracking.
func (p *pollPlanner) markKnown(paths []string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, path := range paths {
		if _, ok := p.files[path]; ok {
			continue
		}
		p.files[path] = &pollFile{discovered: true, fresh: true}
		p.orderDirty = true
		n++
	}
	return n
}

// wantsLastParsed reports whether the next plan is the first load, the
// only one that reads the cursors' last_parsed stamps (the start window).
func (p *pollPlanner) wantsLastParsed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.loaded
}

// markSteady records that the poller re-parses path on every check: its
// cursor is not a byte count (a watermark store), so its size never
// settles to the cursor and only a re-parse shows new data. From then on
// it is checked every tick, within the shared cap.
func (p *pollPlanner) markSteady(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if f, ok := p.files[path]; ok {
		f.steady = true
	}
}

// tracked reports whether the planner knows path (a cursor row at the last
// load, or a discovered file).
func (p *pollPlanner) tracked(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.files[path]
	return ok
}
