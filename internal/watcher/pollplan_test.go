package watcher

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/store"
)

// pollT0 is the fixed "now" of the planner tests.
var pollT0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// TestClassifyPollRules has one case per row of pollRules, plus the edges
// of the first row.
func TestClassifyPollRules(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	cases := []struct {
		name string
		file pollFile
		want pollClass
	}{
		{"row 1: active a moment ago", pollFile{activeAt: pollT0.Add(-time.Second)}, pollHot},
		{"row 1: active just inside the quiet period", pollFile{activeAt: pollT0.Add(-tune.hotQuiet + time.Second)}, pollHot},
		{"row 1 wins over row 2: active and steady", pollFile{activeAt: pollT0, steady: true}, pollHot},
		{"row 1 wins over row 3: active and fresh", pollFile{activeAt: pollT0, fresh: true}, pollHot},
		{"row 1 edge: active exactly one quiet period ago", pollFile{activeAt: pollT0.Add(-tune.hotQuiet)}, pollCold},
		{"row 2: steady, never active", pollFile{steady: true}, pollSteady},
		{"row 2: steady, active long ago", pollFile{steady: true, activeAt: pollT0.Add(-2 * tune.hotQuiet)}, pollSteady},
		{"row 2 wins over row 3: steady and fresh", pollFile{steady: true, fresh: true}, pollSteady},
		{"row 3: fresh, never active", pollFile{fresh: true}, pollFresh},
		{"row 3: fresh, active long ago", pollFile{fresh: true, activeAt: pollT0.Add(-2 * tune.hotQuiet)}, pollFresh},
		{"row 4: never active", pollFile{}, pollCold},
		{"row 4: active long ago", pollFile{activeAt: pollT0.Add(-2 * tune.hotQuiet)}, pollCold},
	}
	for _, tc := range cases {
		f := tc.file
		if got := classifyPoll(&f, pollT0, tune); got != tc.want {
			t.Errorf("%s: class %s, want %s", tc.name, got, tc.want)
		}
	}
}

// TestColdSliceSize pins ceil(cold x tick / sweep) and its clamps.
func TestColdSliceSize(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	cases := []struct {
		name string
		cold int
		tick time.Duration
		want int
	}{
		{"nothing cold", 0, 2 * time.Second, 0},
		{"one cold file", 1, 2 * time.Second, 1},
		{"rounds up: ceil(31 x 2 / 30)", 31, 2 * time.Second, 3},
		{"the operator node: 6,726 rows", 6726, 2 * time.Second, 449},
		{"6,000 rows", 6000, 2 * time.Second, 400},
		{"the cap still holds the 30 s sweep at 7,680 cold files", 7680, 2 * time.Second, 512},
		{"capped past that: the sweep stretches", 7681, 2 * time.Second, 512},
		{"capped", 30000, 2 * time.Second, 512},
		{"no tick uses the default", 6000, 0, 400},
		{"tick longer than the sweep checks everything", 10, 2 * time.Minute, 10},
	}
	for _, tc := range cases {
		if got := coldSliceSize(tc.cold, tc.tick, tune); got != tc.want {
			t.Errorf("%s: coldSliceSize(%d, %v) = %d, want %d", tc.name, tc.cold, tc.tick, got, tc.want)
		}
	}
}

// TestPollShippedTuning pins the shipped limits the rest of the tests
// shrink or derive from: a cold file is checked at least every 30 s (up to
// the slice cap), and the per-tick caps that bound a pass's cost.
func TestPollShippedTuning(t *testing.T) {
	t.Parallel()
	want := pollTuning{
		hotQuiet:   30 * time.Minute,
		startupHot: time.Hour,
		sweep:      30 * time.Second,
		hotMax:     256,
		coldMax:    512,
		freshMax:   128,
	}
	if got := defaultPollTuning(); got != want {
		t.Errorf("defaultPollTuning() = %+v, want %+v", got, want)
	}
}

// classesOf returns the class each path got in a plan.
func classesOf(p pollPlan) map[string]pollClass {
	out := map[string]pollClass{}
	for _, tgt := range p.Targets {
		out[tgt.Path] = tgt.Class
	}
	return out
}

// TestPollPlannerMergeRules covers the activity rules of merge, observe,
// markDiscovered and markKnown, one case per rule.
func TestPollPlannerMergeRules(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	tick := 2 * time.Second
	recent := store.CursorEntry{SourceFile: "/r/recent.jsonl", ByteOffset: 10, LastParsed: pollT0.Add(-10 * time.Minute)}
	old := store.CursorEntry{SourceFile: "/r/old.jsonl", ByteOffset: 20, LastParsed: pollT0.Add(-48 * time.Hour)}
	unstamped := store.CursorEntry{SourceFile: "/r/unstamped.jsonl", ByteOffset: 30}

	t.Run("first load: parsed within the start window is hot, the rest cold", func(t *testing.T) {
		p := newPollPlanner(tune)
		got := classesOf(p.plan(pollT0, tick, []store.CursorEntry{recent, old, unstamped}))
		if got[recent.SourceFile] != pollHot {
			t.Errorf("recent: %v, want hot", got[recent.SourceFile])
		}
		for _, c := range []store.CursorEntry{old, unstamped} {
			if cl, ok := got[c.SourceFile]; ok && cl != pollCold {
				t.Errorf("%s: %v, want cold", c.SourceFile, cl)
			}
		}
	})

	t.Run("a row that appears after the first load is fresh until checked", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		late := store.CursorEntry{SourceFile: "/r/late.jsonl", ByteOffset: 5, LastParsed: pollT0}
		got := classesOf(p.plan(pollT0.Add(tick), tick, []store.CursorEntry{old, late}))
		if got[late.SourceFile] != pollFresh {
			t.Fatalf("late row: %v, want fresh", got[late.SourceFile])
		}
		// Checked, with an old modification time: it joins the cold rotation.
		p.observe(late.SourceFile, pollT0.Add(-24*time.Hour), false, pollT0.Add(tick))
		p2 := p.plan(pollT0.Add(2*tick), tick, []store.CursorEntry{old, late})
		if p2.Fresh != 0 || p2.Hot != 0 || p2.ColdTotal != 2 {
			t.Errorf("after the check: hot %d fresh %d cold %d, want 0/0/2", p2.Hot, p2.Fresh, p2.ColdTotal)
		}
	})

	t.Run("a fresh row with a recent modification time turns hot", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, nil)
		late := store.CursorEntry{SourceFile: "/r/late.jsonl", ByteOffset: 5}
		p.plan(pollT0.Add(tick), tick, []store.CursorEntry{late})
		p.observe(late.SourceFile, pollT0.Add(tick-time.Second), false, pollT0.Add(tick))
		if got := classesOf(p.plan(pollT0.Add(2*tick), tick, []store.CursorEntry{late})); got[late.SourceFile] != pollHot {
			t.Errorf("late row written a second ago: %v, want hot", got[late.SourceFile])
		}
	})

	t.Run("a cursor that moved between loads is activity", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		moved := old
		moved.ByteOffset = 99
		got := classesOf(p.plan(pollT0.Add(tick), tick, []store.CursorEntry{moved}))
		if got[old.SourceFile] != pollHot {
			t.Errorf("moved cursor: %v, want hot", got[old.SourceFile])
		}
		// It stays hot for the quiet period, then goes cold.
		later := pollT0.Add(tick + tune.hotQuiet + time.Second)
		if p3 := p.plan(later, tick, []store.CursorEntry{moved}); p3.Hot != 0 {
			t.Errorf("after the quiet period: %d hot, want 0", p3.Hot)
		}
	})

	t.Run("a row that disappears is dropped", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old, recent})
		if pl := p.plan(pollT0.Add(tick), tick, []store.CursorEntry{recent}); pl.Tracked != 1 || p.tracked(old.SourceFile) {
			t.Errorf("tracked %d (old still tracked: %v), want 1", pl.Tracked, p.tracked(old.SourceFile))
		}
	})

	t.Run("a discovered file is hot and tracked without a row", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		p.markDiscovered("/r/new.jsonl", pollT0)
		pl := p.plan(pollT0.Add(tick), tick, []store.CursorEntry{old})
		got := classesOf(pl)
		if got["/r/new.jsonl"] != pollHot {
			t.Fatalf("discovered file: %v, want hot", got["/r/new.jsonl"])
		}
		for _, tgt := range pl.Targets {
			if tgt.Path == "/r/new.jsonl" && tgt.Offset != 0 {
				t.Errorf("discovered file without a row: offset %d, want 0", tgt.Offset)
			}
		}
		// Still tracked once quiet, as long as the file exists.
		quiet := pollT0.Add(tune.hotQuiet + time.Minute)
		p.plan(quiet, tick, []store.CursorEntry{old})
		if !p.tracked("/r/new.jsonl") {
			t.Fatal("discovered file dropped while it still exists")
		}
		// Gone: dropped.
		p.observe("/r/new.jsonl", time.Time{}, true, quiet)
		if p.tracked("/r/new.jsonl") {
			t.Error("discovered file still tracked after its stat said it is gone")
		}
	})

	t.Run("a discovered file that gains its row becomes an ordinary row", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, nil)
		p.markDiscovered("/r/new.jsonl", pollT0)
		row := store.CursorEntry{SourceFile: "/r/new.jsonl", ByteOffset: 7}
		// The row appears late in the quiet period: the file stays hot from
		// its discovery, and gaining the row does not restart the period.
		late := pollT0.Add(tune.hotQuiet - time.Minute)
		if got := classesOf(p.plan(late, tick, []store.CursorEntry{row})); got[row.SourceFile] != pollHot {
			t.Fatalf("discovered file with its new row: %v, want hot", got[row.SourceFile])
		}
		if pl := p.plan(pollT0.Add(tune.hotQuiet+time.Second), tick, []store.CursorEntry{row}); pl.Hot != 0 {
			t.Errorf("gaining the row kept the file hot past the quiet period from its discovery")
		}
		// Its row deleted again: dropped like any row.
		p.plan(pollT0.Add(tune.hotQuiet+2*time.Second), tick, nil)
		if p.tracked(row.SourceFile) {
			t.Error("a former discovered file whose row went away is still tracked")
		}
	})

	t.Run("a handed-over file is fresh, then its stat decides", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		if n := p.markKnown([]string{"/r/store.db", "/r/idle.jsonl"}); n != 2 {
			t.Fatalf("markKnown started tracking %d files, want 2", n)
		}
		pl := p.plan(pollT0.Add(tick), tick, []store.CursorEntry{old})
		got := classesOf(pl)
		for _, path := range []string{"/r/store.db", "/r/idle.jsonl"} {
			if got[path] != pollFresh {
				t.Errorf("%s: %v, want fresh", path, got[path])
			}
		}
		for _, tgt := range pl.Targets {
			if tgt.Class == pollFresh && tgt.Offset != 0 {
				t.Errorf("%s handed over without a row: offset %d, want 0", tgt.Path, tgt.Offset)
			}
		}
		// The check: one written a moment ago, one long idle.
		now := pollT0.Add(tick)
		p.observe("/r/store.db", now.Add(-time.Second), false, now)
		p.observe("/r/idle.jsonl", pollT0.Add(-24*time.Hour), false, now)
		got = classesOf(p.plan(pollT0.Add(2*tick), tick, []store.CursorEntry{old}))
		if got["/r/store.db"] != pollHot {
			t.Errorf("handed-over file written a second ago: %v, want hot", got["/r/store.db"])
		}
		if c, ok := got["/r/idle.jsonl"]; ok && c != pollCold {
			t.Errorf("handed-over idle file: %v, want cold", c)
		}
		// Not every tick for ever: quiet for the quiet period, it is cold.
		quiet := now.Add(tune.hotQuiet + time.Second)
		if pl := p.plan(quiet, tick, []store.CursorEntry{old}); pl.Hot != 0 || pl.Fresh != 0 || pl.ColdTotal != 3 {
			t.Errorf("after the quiet period: hot %d fresh %d cold %d, want 0/0/3", pl.Hot, pl.Fresh, pl.ColdTotal)
		}
		if !p.tracked("/r/idle.jsonl") {
			t.Error("a handed-over file was dropped while it still exists")
		}
		p.observe("/r/idle.jsonl", time.Time{}, true, quiet)
		if p.tracked("/r/idle.jsonl") {
			t.Error("a handed-over file is still tracked after its stat said it is gone")
		}
	})

	t.Run("a handed-over file that gains its row is not made active by it", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, nil)
		p.markKnown([]string{"/r/old.jsonl"})
		p.plan(pollT0.Add(tick), tick, nil)
		p.observe("/r/old.jsonl", pollT0.Add(-24*time.Hour), false, pollT0.Add(tick))
		// The poller caught the old file up: its row appears.
		row := store.CursorEntry{SourceFile: "/r/old.jsonl", ByteOffset: 900}
		pl := p.plan(pollT0.Add(2*tick), tick, []store.CursorEntry{row})
		if pl.Hot != 0 || pl.Fresh != 0 || pl.ColdTotal != 1 {
			t.Errorf("caught-up file: hot %d fresh %d cold %d, want 0/0/1", pl.Hot, pl.Fresh, pl.ColdTotal)
		}
		// A later move of its row is activity, as for any row.
		row.ByteOffset = 950
		if got := classesOf(p.plan(pollT0.Add(3*tick), tick, []store.CursorEntry{row})); got[row.SourceFile] != pollHot {
			t.Errorf("moved row: %v, want hot", got[row.SourceFile])
		}
	})

	t.Run("markKnown leaves a tracked file as it is", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{recent})
		if n := p.markKnown([]string{recent.SourceFile}); n != 0 {
			t.Errorf("markKnown re-tracked %d files, want 0", n)
		}
		if got := classesOf(p.plan(pollT0.Add(tick), tick, []store.CursorEntry{recent})); got[recent.SourceFile] != pollHot {
			t.Errorf("hot row after markKnown: %v, want hot", got[recent.SourceFile])
		}
	})

	t.Run("handed over before the first load: the start window still applies", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.markKnown([]string{recent.SourceFile, old.SourceFile, "/r/norow.db"})
		got := classesOf(p.plan(pollT0, tick, []store.CursorEntry{recent, old}))
		if got[recent.SourceFile] != pollHot {
			t.Errorf("recent: %v, want hot", got[recent.SourceFile])
		}
		if c, ok := got[old.SourceFile]; ok && c != pollCold {
			t.Errorf("old: %v, want cold (a row on the first load is not fresh)", c)
		}
		if got["/r/norow.db"] != pollFresh {
			t.Errorf("handed-over file without a row: %v, want fresh", got["/r/norow.db"])
		}
	})

	t.Run("wantsLastParsed is true until the first load", func(t *testing.T) {
		p := newPollPlanner(tune)
		if !p.wantsLastParsed() {
			t.Fatal("a new planner does not want last_parsed")
		}
		p.markKnown([]string{"/r/x.jsonl"})
		if !p.wantsLastParsed() {
			t.Fatal("markKnown counted as the first load")
		}
		p.plan(pollT0, tick, nil)
		if p.wantsLastParsed() {
			t.Error("the planner still wants last_parsed after its first load")
		}
	})

	t.Run("a vanished file with a row stays tracked while its row does", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		p.observe(old.SourceFile, time.Time{}, true, pollT0)
		if !p.tracked(old.SourceFile) {
			t.Error("a cursor row's file was dropped on a failed stat")
		}
	})

	t.Run("a modification time ahead of the clock counts as now", func(t *testing.T) {
		p := newPollPlanner(tune)
		p.plan(pollT0, tick, []store.CursorEntry{old})
		p.observe(old.SourceFile, pollT0.Add(24*time.Hour), false, pollT0)
		if got := classesOf(p.plan(pollT0.Add(tick), tick, []store.CursorEntry{old})); got[old.SourceFile] != pollHot {
			t.Errorf("future mtime: %v, want hot", got[old.SourceFile])
		}
		if pl := p.plan(pollT0.Add(tune.hotQuiet+time.Second), tick, []store.CursorEntry{old}); pl.Hot != 0 {
			t.Error("a future modification time kept the file hot past the quiet period")
		}
	})
}

// cursorRows builds n cold rows (parsed two days before pollT0) named
// prefix00000... in path order.
func cursorRows(prefix string, n int, lastParsed time.Time) []store.CursorEntry {
	out := make([]store.CursorEntry, n)
	for i := range out {
		out[i] = store.CursorEntry{SourceFile: fmt.Sprintf("/r/%s%05d.jsonl", prefix, i), ByteOffset: int64(i), LastParsed: lastParsed}
	}
	return out
}

// TestPollPlannerHotCap pins that the hot set is capped, most recent
// first, and that the overflow is still checked by the cold rotation.
func TestPollPlannerHotCap(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	tune.hotMax = 2
	tick := 2 * time.Second
	rows := cursorRows("c", 5, pollT0.Add(-48*time.Hour))
	p := newPollPlanner(tune)
	p.plan(pollT0, tick, rows)
	// Activity at different times: c00004 most recent.
	for i, r := range rows {
		p.observe(r.SourceFile, pollT0.Add(time.Duration(i-10)*time.Second), false, pollT0)
	}
	pl := p.plan(pollT0.Add(tick), tick, rows)
	if pl.Hot != 2 || pl.HotOverflow != 3 || pl.ColdTotal != 3 {
		t.Fatalf("hot %d overflow %d cold %d, want 2/3/3", pl.Hot, pl.HotOverflow, pl.ColdTotal)
	}
	got := classesOf(pl)
	if got[rows[4].SourceFile] != pollHot || got[rows[3].SourceFile] != pollHot {
		t.Errorf("the two most recent are not the hot ones: %v", got)
	}
}

// TestPollPlannerCapKeepsActiveBeforeSteady pins the shared every-tick cap:
// active files first, then steady ones; the overflow rotates with the cold.
func TestPollPlannerCapKeepsActiveBeforeSteady(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	tune.hotMax = 3
	tick := 2 * time.Second
	steady := cursorRows("s", 3, pollT0.Add(-48*time.Hour))
	active := cursorRows("a", 2, pollT0.Add(-48*time.Hour))
	rows := append(append([]store.CursorEntry(nil), steady...), active...)
	p := newPollPlanner(tune)
	p.plan(pollT0, tick, rows)
	for _, r := range steady {
		p.markSteady(r.SourceFile)
	}
	for _, r := range active {
		p.observe(r.SourceFile, pollT0.Add(-time.Minute), false, pollT0)
	}
	pl := p.plan(pollT0.Add(tick), tick, rows)
	if pl.Hot != 2 || pl.Steady != 1 || pl.HotOverflow != 2 || pl.ColdTotal != 2 {
		t.Fatalf("hot %d steady %d overflow %d cold %d, want 2/1/2/2", pl.Hot, pl.Steady, pl.HotOverflow, pl.ColdTotal)
	}
	got := classesOf(pl)
	if got[steady[0].SourceFile] != pollSteady {
		t.Errorf("the first steady file in path order is not kept: %v", got)
	}
	// Without the cap pressure every steady file is checked every tick,
	// long after its last activity.
	tune.hotMax = pollHotMax
	p2 := newPollPlanner(tune)
	p2.plan(pollT0, tick, steady)
	for _, r := range steady {
		p2.markSteady(r.SourceFile)
	}
	later := pollT0.Add(2 * tune.hotQuiet)
	if pl2 := p2.plan(later, tick, steady); pl2.Steady != 3 {
		t.Errorf("steady files checked this tick: %d, want 3", pl2.Steady)
	}
}

// TestPollPlannerFreshCap pins that newly appeared rows are checked at most
// freshMax per tick, and all of them within a few ticks.
func TestPollPlannerFreshCap(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	tune.freshMax = 2
	tick := 2 * time.Second
	p := newPollPlanner(tune)
	p.plan(pollT0, tick, nil)
	rows := cursorRows("f", 5, pollT0)
	seen := map[string]int{}
	for k := 1; k <= 3; k++ {
		now := pollT0.Add(time.Duration(k) * tick)
		pl := p.plan(now, tick, rows)
		if pl.Fresh > 2 {
			t.Fatalf("tick %d: %d fresh checks, want <= 2", k, pl.Fresh)
		}
		for _, tgt := range pl.Targets {
			if tgt.Class == pollFresh {
				seen[tgt.Path]++
				p.observe(tgt.Path, pollT0.Add(-24*time.Hour), false, now)
			}
		}
	}
	for _, r := range rows {
		if seen[r.SourceFile] != 1 {
			t.Errorf("%s: %d fresh checks, want exactly 1", r.SourceFile, seen[r.SourceFile])
		}
	}
}

// TestPollPlannerColdRotationCoversEveryFile pins the sweep bound: every
// cold file is checked within sweep/tick ticks, each exactly once per
// round, and the rotation survives rows coming and going.
func TestPollPlannerColdRotationCoversEveryFile(t *testing.T) {
	t.Parallel()
	tune := defaultPollTuning()
	tick := 2 * time.Second
	rows := cursorRows("c", 100, pollT0.Add(-48*time.Hour))
	p := newPollPlanner(tune)
	ticks := int(tune.sweep / tick) // 15
	counts := map[string]int{}
	for k := 0; k < ticks; k++ {
		pl := p.plan(pollT0.Add(time.Duration(k)*tick), tick, rows)
		if pl.Cold != 7 { // ceil(100 x 2 / 30)
			t.Fatalf("tick %d: %d cold checks, want 7", k, pl.Cold)
		}
		for _, tgt := range pl.Targets {
			counts[tgt.Path]++
		}
	}
	for _, r := range rows {
		if n := counts[r.SourceFile]; n < 1 || n > 2 {
			t.Errorf("%s checked %d times in one sweep, want 1 or 2", r.SourceFile, n)
		}
	}

	// Membership changes mid-sweep: drop half, add new ones. Every file
	// present for a whole sweep is still checked within it.
	rows2 := append(append([]store.CursorEntry(nil), rows[50:]...), cursorRows("d", 40, pollT0.Add(-48*time.Hour))...)
	base := pollT0.Add(time.Duration(ticks) * tick)
	// The new rows are fresh on this load; their one check finds them old.
	for _, tgt := range p.plan(base, tick, rows2).Targets {
		p.observe(tgt.Path, pollT0.Add(-24*time.Hour), false, base)
	}
	counts = map[string]int{}
	for k := 1; k <= ticks; k++ {
		for _, tgt := range p.plan(base.Add(time.Duration(k)*tick), tick, rows2).Targets {
			counts[tgt.Path]++
		}
	}
	var missed []string
	for _, r := range rows2 {
		if counts[r.SourceFile] == 0 {
			missed = append(missed, r.SourceFile)
		}
	}
	sort.Strings(missed)
	if len(missed) > 0 {
		t.Errorf("%d files never checked within a sweep after the change: %v", len(missed), missed)
	}
}

// TestPollPlannerTargetsOrder pins the output order: hot, then fresh, then
// the cold slice.
func TestPollPlannerTargetsOrder(t *testing.T) {
	t.Parallel()
	tick := 2 * time.Second
	p := newPollPlanner(defaultPollTuning())
	hot := store.CursorEntry{SourceFile: "/r/z-hot.jsonl", LastParsed: pollT0}
	cold := cursorRows("a", 3, pollT0.Add(-48*time.Hour))
	p.plan(pollT0, tick, append([]store.CursorEntry{hot}, cold...))
	fresh := store.CursorEntry{SourceFile: "/r/m-fresh.jsonl"}
	pl := p.plan(pollT0.Add(tick), tick, append([]store.CursorEntry{hot, fresh}, cold...))
	var order []pollClass
	for _, tgt := range pl.Targets {
		order = append(order, tgt.Class)
	}
	want := []pollClass{pollHot, pollFresh, pollCold}
	if len(order) != len(want) {
		t.Fatalf("classes %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("classes %v, want %v", order, want)
		}
	}
}
