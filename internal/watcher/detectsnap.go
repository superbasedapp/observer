package watcher

import (
	"sync"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// detectsnap.go owns the root -> adapter map the cursor poller routes a grown
// file through (adapterFor).
//
// WHY. adapterFor used to call registry.Detected on every grown cursor row,
// and Detected stats every adapter's watch paths. A watermark store (a
// SQLite-backed adapter, whose size never equals its cursor) is processed on
// every poll tick, and each live transcript on each tick it grows, so a node
// with about 50 adapters stat'ed a few hundred paths every two seconds,
// over DrvFs on a WSL node (L497 profile: 7% of a settled daemon's CPU).
//
// THE RULE. The map is rebuilt on every detection pass and only there: the
// startup scan and the five-minute safety scan (scan), every discovery walk
// (discoverOnce), the root detector every rootDetectInterval (30 s by
// default) and RefreshRoots (both through applyDetectedRoots). Those passes
// are where a tool installed mid-daemon is already noticed, so the poller
// learns about a new or vanished watch root on the same pass the rest of
// the watcher does, never later. Before the first pass, adapterFor detects
// for itself.

// detectedRoots holds the last detection pass's root -> adapter map.
type detectedRoots struct {
	mu     sync.Mutex
	byRoot map[string]adapter.Adapter // nil until the first detection pass
}

// detect runs adapter detection, records the root -> adapter map adapterFor
// routes through, and returns the detected adapters. Every detection pass of
// the watcher goes through here.
func (w *Watcher) detect() []adapter.Adapter {
	detected := w.registry.Detected(w.allow)
	byRoot := make(map[string]adapter.Adapter, len(detected))
	for _, a := range detected {
		for _, root := range w.watchRoots(a) {
			byRoot[root] = a
		}
	}
	w.detected.mu.Lock()
	w.detected.byRoot = byRoot
	w.detected.mu.Unlock()
	return detected
}

// detectedByRoot returns the last detection pass's map, detecting first when
// no pass has run yet. The map is shared and must be treated as read-only.
func (w *Watcher) detectedByRoot() map[string]adapter.Adapter {
	w.detected.mu.Lock()
	m := w.detected.byRoot
	w.detected.mu.Unlock()
	if m != nil {
		return m
	}
	w.detect()
	w.detected.mu.Lock()
	defer w.detected.mu.Unlock()
	return w.detected.byRoot
}

// liveProjectionRoots returns the live map's sandbox projection roots (G27),
// which are only in the live map, so the poll safety net covers them too.
func (w *Watcher) liveProjectionRoots() map[string]adapter.Adapter {
	w.liveMu.Lock()
	defer w.liveMu.Unlock()
	var out map[string]adapter.Adapter
	for root, a := range w.byRoot {
		if _, ok := a.(*projectionAdapter); ok {
			if out == nil {
				out = make(map[string]adapter.Adapter, 1)
			}
			out[root] = a
		}
	}
	return out
}
