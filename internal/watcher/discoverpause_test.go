package watcher

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestDiscoverPauseSpacesSlowWalks pins discovery's spacing: a fast walk
// keeps the fixed period (the "found within about this period plus one walk"
// promise), a walk longer than the period waits its own length, so walks
// take at most about half of the time, and no pause is longer than
// pollDiscoverMaxPause (ruling L-500). Before, the pause was always the
// fixed period, so an 80 s walk ran 89% of the time.
func TestDiscoverPauseSpacesSlowWalks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		every, took time.Duration
		want        time.Duration
	}{
		{"fast walk keeps the period", 10 * time.Second, 1200 * time.Millisecond, 10 * time.Second},
		{"walk as long as the period", 10 * time.Second, 10 * time.Second, 10 * time.Second},
		{"slow walk waits its own length", 10 * time.Second, 45 * time.Second, 45 * time.Second},
		{"walk as long as the cap", 10 * time.Second, 60 * time.Second, 60 * time.Second},
		{"very slow walk waits the cap", 10 * time.Second, 80 * time.Second, 60 * time.Second},
		{"five minute walk waits the cap", 10 * time.Second, 5 * time.Minute, 60 * time.Second},
		{"period above the cap is kept", 2 * time.Minute, 5 * time.Minute, 2 * time.Minute},
		{"cancelled walk", 10 * time.Second, 0, 10 * time.Second},
	}
	for _, c := range cases {
		if got := discoverPause(c.every, c.took); got != c.want {
			t.Errorf("%s: discoverPause(%v, %v) = %v, want %v", c.name, c.every, c.took, got, c.want)
		}
	}
}

// TestRunDiscoveryWaitsOutASlowWalk drives the loop itself: a walk that
// takes (by the watcher's clock) a minute is not followed by another walk
// 10 ms later. Without the spacing the loop walks every 10 ms.
func TestRunDiscoveryWaitsOutASlowWalk(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	a := &countingRootsAdapter{roots: []string{root}}
	reg := adapter.NewRegistry()
	reg.Register(a)
	w := New(nil, reg, Options{Logger: discardLogger()})
	w.discoverEvery = 10 * time.Millisecond
	// Every reading of the clock is a minute after the previous one, so
	// each walk measures as taking minutes.
	var ticks atomic.Int64
	base := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	w.clock = func() time.Time { return base.Add(time.Duration(ticks.Add(1)) * time.Minute) }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.runDiscovery(ctx) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done

	// One walk asks the adapter for its paths a handful of times; thirty
	// walks (one per 10 ms) would ask a hundred times.
	if got := a.watchPathsCalls(); got > 10 {
		t.Fatalf("adapter asked for its watch paths %d times in 300 ms: discovery kept walking after a slow walk", got)
	}
}
