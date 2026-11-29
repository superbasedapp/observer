package local

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// TestLimitsMapping: one case per row of the limits mapping; a limit absent
// from granted, or of 0, takes the backend default (W3-FIX-C item 4), one
// case per limit, and an unknown key changes nothing.
func TestLimitsMapping(t *testing.T) {
	d := sandboxexec.DefaultCaps()
	defaults := extrun.Limits{
		Wall:        time.Duration(d[sandboxexec.LimitWallMS]) * time.Millisecond,
		StdoutBytes: d[sandboxexec.LimitOutputBytes], StderrBytes: d[sandboxexec.LimitOutputBytes],
		MemoryBytes: d[sandboxexec.LimitMemoryBytes],
		Children:    int(d[sandboxexec.LimitPids]),
		CPU:         time.Duration(d[sandboxexec.LimitCPUMS]) * time.Millisecond,
	}
	with := func(mut func(*extrun.Limits)) extrun.Limits {
		l := defaults
		mut(&l)
		return l
	}
	all := map[string]int64{sandboxexec.LimitWallMS: 1500, sandboxexec.LimitOutputBytes: 4096, sandboxexec.LimitMemoryBytes: 1 << 28, sandboxexec.LimitPids: 32, sandboxexec.LimitCPUMS: 2500}
	without := func(k string, zero bool) map[string]int64 {
		m := map[string]int64{}
		for n, v := range all {
			m[n] = v
		}
		if zero {
			m[k] = 0
		} else {
			delete(m, k)
		}
		return m
	}
	set := extrun.Limits{Wall: 1500 * time.Millisecond, StdoutBytes: 4096, StderrBytes: 4096, MemoryBytes: 1 << 28, Children: 32, CPU: 2500 * time.Millisecond}
	withSet := func(mut func(*extrun.Limits)) extrun.Limits {
		l := set
		mut(&l)
		return l
	}
	cases := []struct {
		name    string
		granted map[string]int64
		want    extrun.Limits
	}{
		{"wall_ms -> Wall", map[string]int64{sandboxexec.LimitWallMS: 1500}, with(func(l *extrun.Limits) { l.Wall = 1500 * time.Millisecond })},
		{"output_bytes -> StdoutBytes and StderrBytes", map[string]int64{sandboxexec.LimitOutputBytes: 4096}, with(func(l *extrun.Limits) { l.StdoutBytes, l.StderrBytes = 4096, 4096 })},
		{"memory_bytes -> MemoryBytes", map[string]int64{sandboxexec.LimitMemoryBytes: 1 << 28}, with(func(l *extrun.Limits) { l.MemoryBytes = 1 << 28 })},
		{"pids -> Children", map[string]int64{sandboxexec.LimitPids: 32}, with(func(l *extrun.Limits) { l.Children = 32 })},
		{"cpu_ms -> CPU", map[string]int64{sandboxexec.LimitCPUMS: 2500}, with(func(l *extrun.Limits) { l.CPU = 2500 * time.Millisecond })},
		{"every limit granted", all, set},
		{"nothing granted: every backend default", nil, defaults},
		{"0 and unknown keys: the backend default", map[string]int64{sandboxexec.LimitWallMS: 0, "disk": 9}, defaults},
		{"memory_bytes 0", without(sandboxexec.LimitMemoryBytes, true), withSet(func(l *extrun.Limits) { l.MemoryBytes = defaults.MemoryBytes })},
		{"memory_bytes absent", without(sandboxexec.LimitMemoryBytes, false), withSet(func(l *extrun.Limits) { l.MemoryBytes = defaults.MemoryBytes })},
		{"pids 0", without(sandboxexec.LimitPids, true), withSet(func(l *extrun.Limits) { l.Children = defaults.Children })},
		{"pids absent", without(sandboxexec.LimitPids, false), withSet(func(l *extrun.Limits) { l.Children = defaults.Children })},
		{"cpu_ms 0", without(sandboxexec.LimitCPUMS, true), withSet(func(l *extrun.Limits) { l.CPU = defaults.CPU })},
		{"cpu_ms absent", without(sandboxexec.LimitCPUMS, false), withSet(func(l *extrun.Limits) { l.CPU = defaults.CPU })},
		{"wall_ms 0", without(sandboxexec.LimitWallMS, true), withSet(func(l *extrun.Limits) { l.Wall = defaults.Wall })},
		{"output_bytes 0", without(sandboxexec.LimitOutputBytes, true), withSet(func(l *extrun.Limits) { l.StdoutBytes, l.StderrBytes = defaults.StdoutBytes, defaults.StderrBytes })},
	}
	if defaults.MemoryBytes <= 0 || defaults.Children <= 0 || defaults.CPU <= 0 || defaults.Wall <= 0 || defaults.StdoutBytes <= 0 {
		t.Fatalf("a backend default is unlimited: %+v", defaults)
	}
	if len(limitTable) != 5 {
		t.Fatalf("the limits table has %d rows; each needs a case", len(limitTable))
	}
	for _, tc := range cases {
		if got := mapLimits(tc.granted); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestOutcomeMapping: one case per row of the outcome mapping, and an
// outcome no row names is error.
func TestOutcomeMapping(t *testing.T) {
	cases := []struct {
		res       extrun.Result
		want      string
		detailHas string
	}{
		{extrun.Result{Outcome: extrun.OutcomeRefused, Reason: extrun.RefuseIsolationFailed, Detail: "no bwrap"}, sandboxexec.OutcomeRefused, "refused (isolation_failed): no bwrap"},
		{extrun.Result{Outcome: extrun.OutcomeStartFailed, Detail: "the program could not be started: x"}, sandboxexec.OutcomeError, "could not be started"},
		{extrun.Result{Outcome: extrun.OutcomeTimeout}, sandboxexec.OutcomeTimeout, "wall-time limit"},
		{extrun.Result{Outcome: extrun.OutcomeCanceled}, sandboxexec.OutcomeKilled, "its call ended"},
		{extrun.Result{Outcome: extrun.OutcomeOutputCap}, sandboxexec.OutcomeKilled, "output_bytes"},
		{extrun.Result{Outcome: extrun.OutcomeChildrenCap}, sandboxexec.OutcomeKilled, "pids"},
		{extrun.Result{Outcome: extrun.OutcomeSignaled, Signal: "killed"}, sandboxexec.OutcomeKilled, "signal killed"},
		{extrun.Result{Outcome: extrun.OutcomeExitNonZero, ExitCode: 3}, sandboxexec.OutcomeError, "status 3"},
		{extrun.Result{Outcome: extrun.OutcomeOK}, sandboxexec.OutcomeOK, ""},
	}
	if len(cases) != len(outcomeTable) {
		t.Fatalf("%d cases for %d outcome rows", len(cases), len(outcomeTable))
	}
	for i, tc := range cases {
		if outcomeTable[i].from != tc.res.Outcome {
			t.Fatalf("row %d maps %q, case is %q", i, outcomeTable[i].from, tc.res.Outcome)
		}
		got, detail := mapOutcome(tc.res)
		if got != tc.want || !strings.Contains(detail, tc.detailHas) || (tc.detailHas == "" && detail != "") {
			t.Errorf("%s: (%q, %q), want %q with %q", tc.res.Outcome, got, detail, tc.want, tc.detailHas)
		}
	}
	if got, _ := mapOutcome(extrun.Result{Outcome: extrun.OutcomeCached}); got != sandboxexec.OutcomeError {
		t.Errorf("cached = %q, want error", got)
	}
}

// TestUsedFromResultAbsentMeansNotMeasured: only measured keys are present;
// a run whose program never started measured nothing.
func TestUsedFromResultAbsentMeansNotMeasured(t *testing.T) {
	cases := []struct {
		name string
		res  extrun.Result
		want map[string]int64
	}{
		{
			"a run that started",
			extrun.Result{Outcome: extrun.OutcomeOK, Duration: 1250 * time.Millisecond, Stdout: []byte("abc"), Stderr: []byte("de")},
			map[string]int64{sandboxexec.UsageWallMS: 1250, sandboxexec.UsageOutputBytes: 5},
		},
		{
			"a run with no output still measured 0 bytes",
			extrun.Result{Outcome: extrun.OutcomeTimeout, Duration: 2 * time.Second},
			map[string]int64{sandboxexec.UsageWallMS: 2000, sandboxexec.UsageOutputBytes: 0},
		},
		{"refused: nothing measured", extrun.Result{Outcome: extrun.OutcomeRefused, Duration: time.Second}, map[string]int64{}},
		{"start failed: nothing measured", extrun.Result{Outcome: extrun.OutcomeStartFailed}, map[string]int64{}},
		// MP-W3-1: the runner's cgroup and startup measurements, each only
		// when the runner says it measured it.
		{
			"cpu, memory and startup measured",
			extrun.Result{
				Outcome: extrun.OutcomeOK, Duration: time.Second,
				CPU: 420*time.Millisecond + 900*time.Microsecond, CPUMeasured: true, PeakMemoryBytes: 64 << 20, PeakMemoryMeasured: true,
				Startup: 35 * time.Millisecond, StartupMeasured: true,
			},
			map[string]int64{
				sandboxexec.UsageWallMS: 1000, sandboxexec.UsageOutputBytes: 0, sandboxexec.UsageCPUMS: 420,
				sandboxexec.UsageMemoryPeakBytes: 64 << 20, sandboxexec.UsageStartupMS: 35,
			},
		},
		{
			"a value without its measured flag is not measured",
			extrun.Result{
				Outcome: extrun.OutcomeOK, Duration: time.Second,
				CPU: time.Second, PeakMemoryBytes: 1, Startup: time.Second,
			},
			map[string]int64{sandboxexec.UsageWallMS: 1000, sandboxexec.UsageOutputBytes: 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := usedFromResult(tc.res)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("usedFromResult = %v, want %v", got, tc.want)
			}
			for _, k := range []string{sandboxexec.UsageCPUMS, sandboxexec.UsageMemoryPeakBytes, sandboxexec.UsageEgressBytes, sandboxexec.UsageStartupMS} {
				if _, want := tc.want[k]; want {
					continue
				}
				if _, ok := got[k]; ok {
					t.Errorf("%s is present; it is not measured here", k)
				}
			}
			for k := range got {
				if !sandboxexec.IsUsageName(k) {
					t.Errorf("%s is not a C3-4 usage name", k)
				}
			}
		})
	}
}

// TestRuntimeTable: the python row starts the shim in isolated mode with the
// code as its argument, and binds the interpreter's library directory.
func TestRuntimeTable(t *testing.T) {
	rt, ok := runtimeFor(sandboxexec.DefaultRuntime)
	if !ok || len(runtimeTable) != 1 {
		t.Fatalf("runtime table = %d rows, python found %v", len(runtimeTable), ok)
	}
	if got := rt.args("/r/project/sbo_tools.py", "/r/project/main.py"); !reflect.DeepEqual(got, []string{"-I", "-B", "-u", "/r/project/sbo_tools.py", "/r/project/main.py"}) {
		t.Fatalf("args = %v", got)
	}
	for in, want := range map[string][]string{
		"/usr/local/bin/python3.13":               {"/usr/local/lib"},
		"/home/u/.pyenv/versions/3.12/bin/python": {"/home/u/.pyenv/versions/3.12/lib"},
		"/bin/python3":                            nil,
	} {
		if got := rt.programDirs(in); !reflect.DeepEqual(got, want) {
			t.Errorf("programDirs(%s) = %v, want %v", in, got, want)
		}
	}
	if !bytes.Contains(rt.shim, []byte("SBO_TOOLS_SOCKET")) || !bytes.Contains(rt.shim, []byte("SBO_TOOLS_KEY")) || !bytes.Contains(rt.shim, []byte("def call(name, args=None)")) {
		t.Fatal("the embedded shim does not read the channel environment or define call")
	}
	if _, ok := runtimeFor("node"); ok {
		t.Fatal("a runtime with no row was found")
	}
}
