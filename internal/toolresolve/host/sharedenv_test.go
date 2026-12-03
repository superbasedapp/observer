package host

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/toolresolve"
)

// TestSharedEnvTTL pins the process-wide Env (daemon CPU lane, 2026-12-02):
// any number of callers inside the TTL share one Env (one login capture, one
// npm probe), it is rebuilt once the TTL passes, and a clock that moved
// backwards rebuilds rather than trusting a negative age.
func TestSharedEnvTTL(t *testing.T) {
	builds := 0
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	prevNew, prevNow := newSharedEnv, sharedEnvNow
	t.Cleanup(func() {
		newSharedEnv, sharedEnvNow = prevNew, prevNow
		sharedEnv.mu.Lock()
		sharedEnv.ok = false
		sharedEnv.mu.Unlock()
	})
	newSharedEnv = func() toolresolve.Env { builds++; return toolresolve.Env{GOOS: "linux"} }
	sharedEnvNow = func() time.Time { return now }
	sharedEnv.mu.Lock()
	sharedEnv.ok = false
	sharedEnv.mu.Unlock()

	steps := []struct {
		advance    time.Duration
		wantBuilds int
	}{
		{0, 1},
		{time.Second, 1},
		{sharedEnvTTL - 2*time.Second, 1},
		{2 * time.Second, 2},
		{-time.Hour, 3},
	}
	for i, s := range steps {
		now = now.Add(s.advance)
		for j := 0; j < 50; j++ {
			SharedEnv()
		}
		if builds != s.wantBuilds {
			t.Fatalf("step %d: builds = %d, want %d", i, builds, s.wantBuilds)
		}
	}
}

// TestSharedEnvFollowsPATH pins review finding 1 (2026-12-02): the shared
// Env is not a stale snapshot of the process environment. A caller that moves
// PATH (a test's t.Setenv, a daemon whose PATH was edited in-process) gets an
// Env built under the new PATH at once, not after the TTL, so a binary that
// exists only in the new dir resolves.
func TestSharedEnvFollowsPATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("writes a POSIX executable stand-in")
	}
	t.Cleanup(func() {
		sharedEnv.mu.Lock()
		sharedEnv.ok = false
		sharedEnv.mu.Unlock()
	})
	const name = "sbo-sharedenv-probe-bin"
	spec := integration.BinaryResolveSpec{Names: integration.BinaryNames{Unix: []string{name}}, NoNpmProbe: true}

	first := t.TempDir()
	t.Setenv("PATH", first)
	if r := toolresolve.Resolve(spec, SharedEnv()); r.Bin != "" {
		t.Fatalf("resolved %q before any binary existed", r.Bin)
	}

	second := t.TempDir()
	bin := filepath.Join(second, name)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", second+string(os.PathListSeparator)+first)
	r := toolresolve.Resolve(spec, SharedEnv())
	if r.Bin != bin {
		t.Fatalf("after PATH moved: bin = %q, want %q (the shared Env kept the old PATH)", r.Bin, bin)
	}

	// HOME and SHELL are part of the key too: moving either rebuilds.
	builds := 0
	prevNew := newSharedEnv
	t.Cleanup(func() { newSharedEnv = prevNew })
	newSharedEnv = func() toolresolve.Env { builds++; return prevNew() }
	SharedEnv()
	if builds != 0 {
		t.Fatalf("an unchanged environment rebuilt the shared Env (%d builds)", builds)
	}
	t.Setenv("HOME", t.TempDir())
	SharedEnv()
	t.Setenv("SHELL", "/bin/sh")
	SharedEnv()
	if builds != 2 {
		t.Fatalf("builds after HOME then SHELL moved = %d, want 2", builds)
	}
}
