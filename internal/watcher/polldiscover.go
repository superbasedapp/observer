package watcher

import (
	"context"
	"io/fs"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// runDiscovery runs the discovery walk once at start (which only records
// what is there) and then, until ctx ends, again after a pause from the
// previous walk's end: discoverEvery, or the previous walk's own duration
// when that is longer, never more than pollDiscoverMaxPause (discoverPause).
//
// Discovery is what finds a NEW session file when fsnotify cannot: a WSL2
// daemon gets no inotify event for a file a Windows process creates under
// /mnt/c. Before it existed, such a file waited for the poller's full scan,
// which opened every session file and, on a large DrvFs corpus, came round
// once every three to four minutes.
func (w *Watcher) runDiscovery(ctx context.Context) {
	timer := time.NewTimer(discoverPause(w.discoverEvery, w.timedDiscover(ctx)))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			timer.Reset(discoverPause(w.discoverEvery, w.timedDiscover(ctx)))
		}
	}
}

// timedDiscover runs one discovery walk and returns how long it took.
func (w *Watcher) timedDiscover(ctx context.Context) time.Duration {
	started := w.now()
	w.discoverOnce(ctx)
	return w.now().Sub(started)
}

// discoverPause is the wait between the end of one discovery walk and the
// start of the next: the walk's own duration, at least every and at most
// pollDiscoverMaxPause (ruling L-500). A fast walk keeps the fixed period, so
// a new session file is still found within about every plus one walk. A slow
// walk (a minute of directory listing over DrvFs on a loaded node) spaces
// itself by its own length instead, so the walks take at most about half of
// the time rather than nearly all of it, and a new file is then found within
// about two walks. The cap keeps a very slow walk (five minutes) from adding
// as long again: it waits pollDiscoverMaxPause, so a new file is found within
// about one walk plus that cap. A period longer than the cap (a test, or a
// future setting) is kept as it is.
func discoverPause(every, took time.Duration) time.Duration {
	if took <= every {
		return every
	}
	return min(took, max(every, pollDiscoverMaxPause))
}

// discoverCandidate is one new session file a discovery walk found.
type discoverCandidate struct {
	adapter adapter.Adapter
	path    string
}

// discoverOnce walks every detected adapter's watch roots with the scan's
// own filters (the allow-list, IsSessionFile, SkipModifiedBefore) and makes
// sure the poll planner covers every session file it finds. It stats
// nothing it already knows, and it runs the adapter's session-file check
// only on a path its previous walk of that root did not record, so a walk
// of known files costs the directory listing alone.
//
// For each walked file the planner does not track (no parse_cursors row at
// its last load, not handed over before), in this order:
//
//   - The very first walk (at start) only records it: the initial scan
//     owns the files that are there.
//   - In a root the previous walk did not record (it did not exist yet),
//     the file is handed to the planner (markKnown), which checks it on a
//     coming tick and processes it then. A root that appears after it was
//     registered gets no hot-add walk of its own (applyDetectedRoots
//     records an absent root as watched), so nothing else would find its
//     files before the safety-net scan.
//   - A file the previous walk of the same root did not record is new: it
//     is ingested now and marked discovered, so the poller checks it on
//     every tick from then on, even before it has a cursor row (a session
//     file is often created empty and written a moment later).
//   - Once the initial full scan has returned, any other file is handed to
//     the planner too: a file that existed with no cursor row (a SQLite store
//     with no captured rows yet, whose first rows go to the -wal file
//     fsnotify ignores; an empty file; a file the scan failed on) or one
//     whose row went away.
//
// It returns how many files it ingested.
func (w *Watcher) discoverOnce(ctx context.Context) int {
	w.discoverMu.Lock()
	defer w.discoverMu.Unlock()
	started := w.now()
	first := w.discoverSeen == nil
	scanDone := w.fullScanDone.Load()
	next := make(map[string]map[string]struct{}, len(w.discoverSeen))
	var (
		cands []discoverCandidate
		known []string
		files int
	)
	for _, a := range w.detect() {
		for _, root := range w.watchRoots(a) {
			if ctx.Err() != nil {
				return 0
			}
			key := a.Name() + "\x00" + root
			prev, walked := w.discoverSeen[key]
			cur := make(map[string]struct{}, len(prev))
			// A file the previous walk recorded passed the adapter's check
			// then, under this same root, so it is not tested again: on a
			// slow file system that check re-resolved the adapter's roots
			// per file (27 to 68 s a walk on DrvFs with a relocated Claude
			// Code home). Only a path new to this root is tested.
			seenBefore := func(path string) bool {
				_, ok := prev[path]
				return ok
			}
			rootOK := w.walkSessionFiles(ctx, a, root, seenBefore, func(path string, d fs.DirEntry) bool {
				cur[path] = struct{}{}
				if first || w.poll.tracked(path) {
					return true
				}
				_, seen := prev[path]
				switch {
				case !walked:
					if w.inModifiedWindow(path, d) {
						known = append(known, path)
					}
				case !seen:
					if w.inModifiedWindow(path, d) {
						cands = append(cands, discoverCandidate{adapter: a, path: path})
					}
				case scanDone:
					if w.inModifiedWindow(path, d) {
						known = append(known, path)
					}
				}
				return true
			})
			if ctx.Err() != nil {
				// A cut-short walk records nothing: the previous record
				// stands for the next pass.
				return 0
			}
			if !rootOK {
				// A root that cannot be read is not recorded, so its walk
				// after it appears is that root's first walk.
				continue
			}
			next[key] = cur
			files += len(cur)
		}
	}
	w.discoverSeen = next
	handed := w.poll.markKnown(known)

	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		// A file another path is processing right now (fsnotify, a scan)
		// is left to it; the poller checks it from the next tick.
		if !w.fileBusy(c.path) {
			if err := w.processFile(ctx, c.adapter, c.path, false); err != nil {
				w.logger.Warn("watcher.discover: process failed",
					"adapter", c.adapter.Name(), "path", c.path, "err", err)
			}
		}
		w.poll.markDiscovered(c.path, w.now())
	}
	switch {
	case first:
		w.logger.Info("watcher.discover: watching for new session files",
			"roots", len(next), "files", files, "every_s", int(w.discoverEvery/time.Second),
			"took_ms", w.now().Sub(started).Milliseconds())
	case len(cands) > 0:
		w.logger.Info("watcher.discover: picked up new session files",
			"files", len(cands), "handed_to_poller", handed,
			"took_ms", w.now().Sub(started).Milliseconds())
	case handed > 0:
		// Debug: a file that keeps leaving the planner (a dangling
		// symlink stats as gone) is handed over again on every walk.
		w.logger.Debug("watcher.discover: handed untracked session files to the poller",
			"files", handed, "took_ms", w.now().Sub(started).Milliseconds())
	}
	return len(cands)
}
