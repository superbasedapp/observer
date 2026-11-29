package extrun_test

import (
	"context"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/extrun/extruntest"
)

// TestRunnerCarriesUsage: the Runner records what the executor read of a
// run's usage and start, and records a value whose Measured flag is false
// (or that is negative) as not measured with zero; a refused run measures
// nothing.
func TestRunnerCarriesUsage(t *testing.T) {
	t.Parallel()
	type usage struct {
		cpu       time.Duration
		cpuOK     bool
		peak      int64
		peakOK    bool
		startup   time.Duration
		startupOK bool
	}
	cases := []struct {
		name  string
		facts extrun.ExecFacts
		want  usage
	}{
		{"everything measured", extrun.ExecFacts{
			CPU: 250 * time.Millisecond, CPUMeasured: true, PeakMemoryBytes: 64 << 20, PeakMemoryMeasured: true,
			Startup: 3 * time.Millisecond, StartupMeasured: true,
		}, usage{250 * time.Millisecond, true, 64 << 20, true, 3 * time.Millisecond, true}},
		{
			"only the startup (no cgroup)",
			extrun.ExecFacts{Startup: 2 * time.Millisecond, StartupMeasured: true},
			usage{startup: 2 * time.Millisecond, startupOK: true},
		},
		{"values without their flags are not readings", extrun.ExecFacts{
			CPU: time.Second, PeakMemoryBytes: 1 << 20, Startup: time.Millisecond,
		}, usage{}},
		{"a negative value is not a reading", extrun.ExecFacts{
			CPU: -time.Second, CPUMeasured: true, PeakMemoryBytes: -1, PeakMemoryMeasured: true, Startup: -1, StartupMeasured: true,
		}, usage{}},
		{"a start failure", extrun.ExecFacts{StartErr: "exec format error"}, usage{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ex := &extruntest.Executor{Facts: func(extrun.Plan) extrun.ExecFacts { return tc.facts }}
			res := extruntest.NewRunner("linux", files, ex, nil).Run(context.Background(), extrun.Request{Component: "projects", Program: extrun.Program{Path: "/usr/bin/git"}})
			got := usage{res.CPU, res.CPUMeasured, res.PeakMemoryBytes, res.PeakMemoryMeasured, res.Startup, res.StartupMeasured}
			if got != tc.want {
				t.Fatalf("usage %+v, want %+v", got, tc.want)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		ex := &extruntest.Executor{Facts: func(extrun.Plan) extrun.ExecFacts {
			return extrun.ExecFacts{CPU: time.Second, CPUMeasured: true, StartupMeasured: true, Startup: time.Second}
		}}
		res := extruntest.NewRunner("linux", files, ex, nil).Run(context.Background(), extrun.Request{Program: extrun.Program{Path: "/usr/bin/git"}})
		if res.Outcome != extrun.OutcomeRefused || res.CPUMeasured || res.PeakMemoryMeasured || res.StartupMeasured || res.CPU != 0 || res.Startup != 0 {
			t.Fatalf("a refused run carries usage: %+v", res)
		}
	})
}
