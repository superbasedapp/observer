package watcher

import (
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// A watermark store (a SQLite database scanned by a row id, a JSON index
// rewritten in place) has no byte cursor, so the poller cannot tell from one
// stat whether it holds anything new, and fsnotify does not see its -wal
// writes: until this file, the poller re-parsed every such store on every
// tick (opened the database and queried it), idle or not. On a node with
// many tools that is most of the poller's parse work.
//
// steadyIdle lets the poller skip that re-parse for an IDLE store whose own
// files have not changed. "Its own files" are the file itself and, for a
// SQLite spelling, its -wal and -journal (the -shm index is derived and
// ignored, as in strictBudgetSQLiteChange). Any change to their size,
// modification time or identity re-parses on that same tick, so a write
// that reaches the store is found exactly as before. Only two things wait
// longer, both bounded by steadyIdleRecheck (the cold sweep, 30 s): a change
// a store's parse reads from some OTHER file (a store that is not
// SelfContained), and a rewrite that leaves size and modification time both
// unchanged. Neither waits at all until the store has been quiet for
// steadyIdleAfter (the hot quiet period, 30 min).

const (
	// steadyIdleAfter is how long a store's own files must have been
	// unchanged, and the store out of the planner's hot class, before an
	// unchanged check may skip the re-parse.
	steadyIdleAfter = pollHotQuiet
	// steadyIdleRecheck is the longest an idle, unchanged store goes
	// without a re-parse: the cold sweep, the same promise an idle
	// byte-offset file has.
	steadyIdleRecheck = pollColdSweep
	// steadyIdleMax bounds the memo; a reset costs one re-parse per store.
	steadyIdleMax = 4096
)

// steadyFile is one of a store's own files at one check.
type steadyFile struct {
	path   string
	exists bool
	info   fs.FileInfo
}

// steadyEntry is what the poller remembers about one store.
type steadyEntry struct {
	// files is the snapshot taken just before the last clean re-parse.
	files []steadyFile
	// parsedAt is when that re-parse ran.
	parsedAt time.Time
	// changedAt is the latest time the store's own files were seen to
	// change, or its cursor to move.
	changedAt time.Time
}

// steadyIdle is the per-watcher memo. Its methods are safe for concurrent
// use, though only the poll loop calls them.
type steadyIdle struct {
	mu      sync.Mutex
	entries map[string]steadyEntry
}

// steadyFacts is what one check knows about a store, for steadyRules.
type steadyFacts struct {
	// known: a clean re-parse of this store is remembered.
	known bool
	// changed: its own files differ from that re-parse's snapshot.
	changed bool
	// hot: the planner holds the store in its hot class this tick (main
	// file modified, or its cursor moved, within the quiet period).
	hot bool
	// recentChange: its own files changed, or its cursor moved, within
	// steadyIdleAfter.
	recentChange bool
	// recentParse: the remembered re-parse ran within steadyIdleRecheck.
	recentParse bool
}

// steadyRule is one row of the decision table, walked top-down; the first
// row that matches decides.
type steadyRule struct {
	name  string
	parse bool
	match func(steadyFacts) bool
}

// steadyRules decides whether the poller re-parses a watermark store.
var steadyRules = []steadyRule{
	{name: "no clean re-parse remembered", parse: true, match: func(f steadyFacts) bool { return !f.known }},
	{name: "its own files changed since the last re-parse", parse: true, match: func(f steadyFacts) bool { return f.changed }},
	{name: "active within the quiet period", parse: true, match: func(f steadyFacts) bool { return f.hot }},
	{name: "its own files changed within the quiet period", parse: true, match: func(f steadyFacts) bool { return f.recentChange }},
	{name: "not re-parsed within the cold sweep", parse: true, match: func(f steadyFacts) bool { return !f.recentParse }},
	{name: "idle and unchanged", parse: false, match: func(steadyFacts) bool { return true }},
}

// decideSteady walks steadyRules.
func decideSteady(f steadyFacts) (parse bool, rule string) {
	for _, r := range steadyRules {
		if r.match(f) {
			return r.parse, r.name
		}
	}
	return true, ""
}

// steadySnapshot stats a store's own files. info is the poll's stat of path
// itself, reused. For a SQLite spelling (the database or one of its
// sidecars, which some adapters track as rows of their own) the snapshot is
// the database, its -wal and its -journal, whichever path was polled. A file
// that cannot be stat'ed for a reason other than not existing fails the
// snapshot (ok false), and the caller re-parses.
func (w *Watcher) steadySnapshot(path string, info fs.FileInfo) (files []steadyFile, ok bool) {
	family := budgetSQLiteFamily(path)
	if len(family) == 0 {
		return []steadyFile{{path: path, exists: true, info: info}}, true
	}
	for _, member := range family {
		if budgetSQLiteDerivedSidecar(member) {
			continue
		}
		if member == path {
			files = append(files, steadyFile{path: member, exists: true, info: info})
			continue
		}
		fi, err := w.statForPoll(member)
		switch {
		case err == nil:
			files = append(files, steadyFile{path: member, exists: true, info: fi})
		case errors.Is(err, fs.ErrNotExist):
			files = append(files, steadyFile{path: member})
		default:
			return nil, false
		}
	}
	return files, true
}

// steadyHot reports whether the planner's hot class counts as activity for
// the polled path. A SQLite -shm index is rewritten by every reader, this
// poller's own re-parse included, so its modification time says nothing
// about writes; the store's real files speak for it through the snapshot.
func steadyHot(path string, class pollClass) bool {
	return class == pollHot && !budgetSQLiteDerivedSidecar(path)
}

// steadyFilesDiffer reports whether two snapshots of the same store differ:
// a file appeared or went, or its size, modification time or identity
// changed.
func steadyFilesDiffer(before, after []steadyFile) bool {
	if len(before) != len(after) {
		return true
	}
	for i := range before {
		a, b := before[i], after[i]
		if a.path != b.path || a.exists != b.exists {
			return true
		}
		if !a.exists {
			continue
		}
		if a.info.Size() != b.info.Size() || !a.info.ModTime().Equal(b.info.ModTime()) {
			return true
		}
		if a.info.Sys() != nil && b.info.Sys() != nil && !os.SameFile(a.info, b.info) {
			return true
		}
	}
	return false
}

// newestModTime is the latest modification time among the files that
// exist, clamped to now.
func newestModTime(files []steadyFile, now time.Time) time.Time {
	var newest time.Time
	for _, f := range files {
		if f.exists && f.info.ModTime().After(newest) {
			newest = f.info.ModTime()
		}
	}
	if newest.After(now) {
		newest = now
	}
	return newest
}

// check decides whether the poller re-parses the store at path this tick.
// It returns the snapshot to remember when the re-parse comes out clean
// (nil when there is nothing to remember).
func (s *steadyIdle) check(path string, files []steadyFile, hot bool, now time.Time) (parse bool, pre []steadyFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, known := s.entries[path]
	facts := steadyFacts{known: known, hot: hot}
	if known {
		facts.changed = steadyFilesDiffer(e.files, files)
		if facts.changed {
			e.changedAt = now
			s.entries[path] = e
		}
		facts.recentChange = now.Sub(e.changedAt) < steadyIdleAfter
		facts.recentParse = now.Sub(e.parsedAt) < steadyIdleRecheck && !now.Before(e.parsedAt)
	}
	parse, _ = decideSteady(facts)
	if !parse {
		return false, nil
	}
	return true, files
}

// parsed records a re-parse of path at now. clean reports a re-parse that
// ran to the end with no error and asked for no retry; anything else drops
// the memo, so the next tick re-parses. moved reports that it moved the
// cursor, which counts as a change.
func (s *steadyIdle) parsed(path string, pre []steadyFile, clean, moved bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !clean || pre == nil {
		delete(s.entries, path)
		return
	}
	e, known := s.entries[path]
	switch {
	case !known:
		// First sight since start: the files themselves say when the
		// store last changed.
		e.changedAt = newestModTime(pre, now)
	case steadyFilesDiffer(e.files, pre):
		e.changedAt = now
	}
	if moved {
		e.changedAt = now
	}
	e.files, e.parsedAt = pre, now
	if s.entries == nil || (!known && len(s.entries) >= steadyIdleMax) {
		s.entries = map[string]steadyEntry{}
	}
	s.entries[path] = e
}

// steadyKey keys the memo by adapter and path, like the other per-file memos.
func steadyKey(a adapter.Adapter, path string) string {
	return a.Name() + "\x00" + path
}
