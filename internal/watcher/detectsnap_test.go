package watcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fsnotify/fsnotify"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestAdapterForDoesNotRedetectPerFile pins the poller's hot path: between
// detection passes adapterFor routes through the last pass's map and asks no
// adapter for its watch paths (Detected stats every one of them). Before the
// snapshot every call ran a full detection.
func TestAdapterForDoesNotRedetectPerFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	a := &countingRootsAdapter{roots: []string{root}}
	reg := adapter.NewRegistry()
	reg.Register(a)
	w := New(nil, reg, Options{Logger: discardLogger()})

	probe := filepath.Join(root, "session.jsonl")
	if got := w.adapterFor(probe); got == nil {
		t.Fatal("first adapterFor: no adapter (it must detect when no pass has run)")
	}
	before := a.watchPathsCalls()
	for i := 0; i < 50; i++ {
		if got := w.adapterFor(probe); got == nil || got.Name() != "counting-roots" {
			t.Fatalf("call %d: adapterFor = %v", i, got)
		}
	}
	if got := a.watchPathsCalls() - before; got != 0 {
		t.Fatalf("50 adapterFor calls asked for watch paths %d times, want 0 between detection passes", got)
	}
}

// TestAdapterForFollowsDetectionPass pins the change signal: a watch root that
// appears or vanishes changes adapterFor's answer on the next detection pass
// (the root detector's, through applyDetectedRoots, and the scans').
func TestAdapterForFollowsDetectionPass(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	oldRoot := filepath.Join(base, "old")
	newRoot := filepath.Join(base, "new")
	if err := os.MkdirAll(oldRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	a := &countingRootsAdapter{roots: []string{oldRoot}}
	reg := adapter.NewRegistry()
	reg.Register(a)
	w := New(nil, reg, Options{Logger: discardLogger()})

	// A live fsnotify set, so applyDetectedRoots runs its detection pass
	// the way the root detector does inside Watch.
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsw.Close() })
	w.liveMu.Lock()
	w.fsw = fsw
	w.byRoot = map[string]adapter.Adapter{}
	w.liveMu.Unlock()
	ctx := context.Background()
	w.applyDetectedRoots(ctx)

	newProbe := filepath.Join(newRoot, "s.jsonl")
	if got := w.adapterFor(newProbe); got != nil {
		t.Fatalf("before the root exists: adapterFor = %v, want nil", got.Name())
	}

	// The tool's sessions directory appears and the adapter now names it.
	if err := os.MkdirAll(newRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	a.setRoots(oldRoot, newRoot)
	w.applyDetectedRoots(ctx)
	if got := w.adapterFor(newProbe); got == nil || got.Name() != "counting-roots" {
		t.Fatalf("after the detection pass: adapterFor = %v, want the adapter", got)
	}

	// Every root vanishes: the adapter is no longer detected, and the next
	// pass (here the scan's) drops it from the map.
	if err := os.RemoveAll(base); err != nil {
		t.Fatal(err)
	}
	w.detect()
	if got := w.adapterFor(newProbe); got != nil {
		t.Fatalf("after the roots vanished: adapterFor = %v, want nil", got.Name())
	}
}
