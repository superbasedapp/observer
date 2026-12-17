package watcher

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestPollPlannerAtCursorSince walks the rules the safety-net scan relies on
// (scanskip.go): only the poller's latest, fresh, at-cursor finding on a
// tracked byte cursor past 0 lets the scan skip a file.
func TestPollPlannerAtCursorSince(t *testing.T) {
	const path = "/r/a.jsonl"
	row := func(off int64) []store.CursorEntry {
		return []store.CursorEntry{{SourceFile: path, ByteOffset: off}}
	}
	t0 := pollT0
	cases := []struct {
		name string
		run  func(p *pollPlanner) time.Time // returns since
		want bool
	}{
		{"never checked", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			return t0
		}, false},
		{"found at its cursor", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.observe(path, t0, false, t0)
			p.noteAtCursor(path, 100, t0)
			return t0
		}, true},
		{"finding older than since", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.noteAtCursor(path, 100, t0)
			return t0.Add(time.Second)
		}, false},
		{"a later check failed", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.noteAtCursor(path, 100, t0)
			p.observe(path, time.Time{}, false, t0.Add(time.Second))
			return t0
		}, false},
		{"a later check found it grown", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.noteAtCursor(path, 100, t0)
			p.observe(path, t0.Add(time.Second), false, t0.Add(time.Second))
			return t0
		}, false},
		{"the cursor moved since", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.noteAtCursor(path, 100, t0)
			p.plan(t0.Add(time.Second), time.Second, row(200))
			return t0
		}, false},
		{"finding for a stale offset", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.noteAtCursor(path, 90, t0)
			return t0
		}, false},
		{"cursor at 0", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(0))
			p.noteAtCursor(path, 0, t0)
			return t0
		}, false},
		{"re-parsed on every check", func(p *pollPlanner) time.Time {
			p.plan(t0, time.Second, row(100))
			p.markSteady(path)
			p.noteAtCursor(path, 100, t0)
			return t0
		}, false},
		{"not tracked", func(p *pollPlanner) time.Time {
			p.noteAtCursor(path, 100, t0)
			return t0
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPollPlanner(defaultPollTuning())
			since := tc.run(p)
			if got := p.atCursorSince(path, since); got != tc.want {
				t.Fatalf("atCursorSince = %v, want %v", got, tc.want)
			}
		})
	}
}
