//go:build linux

package host

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
)

// TestCgroupUsageRead: a run held by its own cgroup v2 (the configured
// parent source) is read, after it exits and before its cgroup is removed,
// for the CPU time and the memory peak it used. The memory peak is read
// only where the run's cgroup has the memory controller and the kernel has
// memory.peak; elsewhere it is not measured. Skips where this host offers
// no writable cgroup v2 directory (no delegation and not root).
func TestCgroupUsageRead(t *testing.T) {
	parent := writableCgroup2Parent(t)
	r := NewRunner(Options{Executor: &Executor{DrainTimeout: 300 * time.Millisecond, CgroupParent: parent, NoSystemdScope: true}})
	cases := []struct {
		name    string
		args    []string
		wall    time.Duration
		outcome extrun.Outcome
		minPeak int64
	}{
		{"exit after touching 64 MiB", []string{"alloc", "64"}, 20 * time.Second, extrun.OutcomeOK, 64 << 20},
		{"killed at the wall cap while spinning", []string{"spin"}, 400 * time.Millisecond, extrun.OutcomeTimeout, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := helperRequest(t, tc.args...)
			req.Limits.Wall = tc.wall
			res := r.Run(context.Background(), req)
			c := res.Containment
			if res.Outcome != tc.outcome || c.Rung != extrun.RungCgroup || c.CgroupSource != extrun.CgroupSourceConfigured {
				t.Fatalf("outcome %s, containment %+v (%s)", res.Outcome, c, res.Detail)
			}
			if !res.CPUMeasured || res.CPU <= 0 {
				t.Fatalf("CPU %v measured %v: the run's cpu.stat was not read", res.CPU, res.CPUMeasured)
			}
			if limit := res.Duration*time.Duration(runtime.NumCPU()) + time.Second; res.CPU > limit {
				t.Fatalf("CPU %v is more than the run could use in %v on %d CPUs", res.CPU, res.Duration, runtime.NumCPU())
			}
			t.Logf("CPU %v in %v (startup %v)", res.CPU, res.Duration, res.Startup)
			// memory.peak exists in the run's cgroup only with the memory
			// controller (enabled from the parent) on a kernel that has it,
			// which the parent's own memory.peak shows.
			_, statErr := os.Stat(filepath.Join(parent, "memory.peak"))
			wantPeak := slices.Contains(c.Controllers, "memory") && statErr == nil
			if res.PeakMemoryMeasured != wantPeak {
				t.Fatalf("peak measured %v, want %v (controllers %v, parent memory.peak: %v)", res.PeakMemoryMeasured, wantPeak, c.Controllers, statErr)
			}
			switch {
			case wantPeak && res.PeakMemoryBytes < tc.minPeak:
				t.Fatalf("peak %d bytes, want at least %d", res.PeakMemoryBytes, tc.minPeak)
			case !wantPeak && res.PeakMemoryBytes != 0:
				t.Fatalf("an unmeasured peak carries %d bytes", res.PeakMemoryBytes)
			case !wantPeak:
				t.Logf("memory peak not measured here (controllers %v): the not-measured path", c.Controllers)
			}
			if left := mustGlob(filepath.Join(parent, "sbo-extrun-*")); len(left) != 0 {
				t.Fatalf("run cgroups left behind after the read: %v", left)
			}
		})
	}
}

// TestProcessGroupRunIsNotMeasured: a run the process-group rung holds
// (no cgroup source) has nothing to read: its usage is not measured, with
// zero values, while its startup still is.
func TestProcessGroupRunIsNotMeasured(t *testing.T) {
	t.Parallel()
	r := NewRunner(Options{Executor: &Executor{DrainTimeout: 300 * time.Millisecond, NoSystemdScope: true}})
	res := r.Run(context.Background(), helperRequest(t, "alloc", "8"))
	if res.Outcome != extrun.OutcomeOK || res.Containment.Rung != extrun.RungProcessGroup {
		t.Fatalf("outcome %s rung %s (%s)", res.Outcome, res.Containment.Rung, res.Detail)
	}
	if res.CPUMeasured || res.CPU != 0 || res.PeakMemoryMeasured || res.PeakMemoryBytes != 0 {
		t.Fatalf("a process-group run reports usage: cpu %v/%v peak %d/%v", res.CPU, res.CPUMeasured, res.PeakMemoryBytes, res.PeakMemoryMeasured)
	}
	if !res.StartupMeasured {
		t.Fatal("the startup of a run that started is not measured")
	}
}

// TestStartupMeasured: every run whose program started records its
// host-side launch latency, within its duration, on each kind of start
// (the not-contained rung's supervisor, the exec-mode trampoline under a
// cgroup, a direct start); a refused run, and a run whose exec failed,
// record none.
func TestStartupMeasured(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		ex    func(t *testing.T) *Executor
		rung  extrun.Rung
		tramp bool
	}{
		{"supervised process group", func(*testing.T) *Executor {
			return &Executor{DrainTimeout: 300 * time.Millisecond, NoSystemdScope: true}
		}, extrun.RungProcessGroup, true},
		{"direct start, no trampoline", func(*testing.T) *Executor {
			return &Executor{DrainTimeout: 300 * time.Millisecond, NoSystemdScope: true, NoTrampoline: true}
		}, extrun.RungProcessGroup, false},
		// Skips where this host has no writable cgroup v2 directory.
		{"exec-mode trampoline in a cgroup", func(t *testing.T) *Executor {
			return &Executor{DrainTimeout: 300 * time.Millisecond, NoSystemdScope: true, CgroupParent: writableCgroup2Parent(t)}
		}, extrun.RungCgroup, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRunner(Options{Executor: tc.ex(t)})
			res := r.Run(context.Background(), helperRequest(t, "exit", "0"))
			if res.Outcome != extrun.OutcomeOK || res.Containment.Rung != tc.rung || res.Trampoline != tc.tramp {
				t.Fatalf("outcome %s rung %s trampoline %v (%s)", res.Outcome, res.Containment.Rung, res.Trampoline, res.Detail)
			}
			if !res.StartupMeasured || res.Startup <= 0 || res.Startup > res.Duration {
				t.Fatalf("startup %v measured %v, duration %v", res.Startup, res.StartupMeasured, res.Duration)
			}
			t.Logf("startup %v of %v", res.Startup, res.Duration)
		})
	}

	t.Run("refused", func(t *testing.T) {
		req := helperRequest(t, "exit", "0")
		req.Component = ""
		res := testRunner().Run(context.Background(), req)
		if res.Outcome != extrun.OutcomeRefused || res.StartupMeasured || res.Startup != 0 {
			t.Fatalf("outcome %s startup %v measured %v", res.Outcome, res.Startup, res.StartupMeasured)
		}
	})
	t.Run("exec failed after the trampoline's ready", func(t *testing.T) {
		dir := t.TempDir()
		notExec := filepath.Join(dir, "not-executable")
		if err := os.WriteFile(notExec, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		facts := (&Executor{DrainTimeout: 300 * time.Millisecond}).Exec(context.Background(), extrun.Plan{
			Path: notExec, Dir: dir, Limits: extrun.Limits{Wall: 10 * time.Second, StdoutBytes: 1024, StderrBytes: 1024},
		})
		if facts.StartErr == "" || facts.StartupMeasured || facts.Startup != 0 {
			t.Fatalf("start error %q, startup %v measured %v", facts.StartErr, facts.Startup, facts.StartupMeasured)
		}
	})
	t.Run("start failed without the trampoline", func(t *testing.T) {
		dir := t.TempDir()
		notExec := filepath.Join(dir, "not-executable")
		if err := os.WriteFile(notExec, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		facts := (&Executor{DrainTimeout: 300 * time.Millisecond, NoTrampoline: true}).Exec(context.Background(), extrun.Plan{
			Path: notExec, Dir: dir, Limits: extrun.Limits{Wall: 10 * time.Second, StdoutBytes: 1024, StderrBytes: 1024},
		})
		if facts.StartErr == "" || facts.StartupMeasured || facts.Startup != 0 {
			t.Fatalf("start error %q, startup %v measured %v", facts.StartErr, facts.Startup, facts.StartupMeasured)
		}
	})
}
