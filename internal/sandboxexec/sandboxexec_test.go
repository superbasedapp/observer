package sandboxexec

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

// The backend facts a cmd layer builds from the registry (see
// cmd/observer-mcpgw/mcpgwapp codeexec.go): one row per D-14 case.
var (
	factsBwrap       = BackendFacts{ID: "bwrap", Local: true, Hosts: []string{"linux", "wsl2"}}
	factsOpenShellOr = BackendFacts{ID: "openshell-org", OrgCompute: true, Hosts: []string{"linux", "wsl2"}}
	factsE2B         = BackendFacts{ID: "e2b", VendorHosted: true, Hosts: []string{"linux", "wsl2"}}
	factsCodespaces  = BackendFacts{ID: "codespaces", Planned: true, VendorHosted: true}
	factsSeatbelt    = BackendFacts{ID: "seatbelt", Local: true, Hosts: []string{"macos"}}
)

// TestD14AllowTable: one case per row of the D-14 allow table, then the
// real-looking facts of four registry rows.
func TestD14AllowTable(t *testing.T) {
	cases := []struct {
		name  string
		facts BackendFacts
		allow bool
		rule  string
	}{
		{"row planned refuses (even when local)", BackendFacts{ID: "x", Planned: true, Local: true}, false, D14RulePlanned},
		{"row consented hosted allows (a key connection whose data-leaves consent is recorded)", BackendFacts{ID: "x", VendorHosted: true, DataLeavesConsented: true}, true, D14RuleConsentedHosted},
		{"row vendor hosted refuses (even when it says local)", BackendFacts{ID: "x", VendorHosted: true, Local: true}, false, D14RuleVendorHosted},
		{"row local allows", BackendFacts{ID: "x", Local: true}, true, D14RuleLocal},
		{"row org compute allows", BackendFacts{ID: "x", OrgCompute: true}, true, D14RuleOrgCompute},
		{"row other refuses", BackendFacts{ID: "x"}, false, D14RuleOther},
		{"bwrap is local", factsBwrap, true, D14RuleLocal},
		{"openshell-org is org compute", factsOpenShellOr, true, D14RuleOrgCompute},
		{"e2b is vendor hosted", factsE2B, false, D14RuleVendorHosted},
		{"codespaces is planned", factsCodespaces, false, D14RulePlanned},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allow, rule := AllowedByD14(tc.facts)
			if allow != tc.allow || rule != tc.rule {
				t.Fatalf("AllowedByD14 = (%v, %q), want (%v, %q)", allow, rule, tc.allow, tc.rule)
			}
		})
	}
	if len(d14Table) != 6 {
		t.Fatalf("the D-14 table has %d rows; a new row needs its own case here", len(d14Table))
	}
}

// fakeExecutor scripts one executor.
type fakeExecutor struct {
	mu   sync.Mutex
	jobs []Job
	run  func(ctx context.Context, job Job, tools Tools) (Result, error)
}

func (f *fakeExecutor) Run(ctx context.Context, job Job, tools Tools) (Result, error) {
	f.mu.Lock()
	f.jobs = append(f.jobs, job)
	f.mu.Unlock()
	if f.run != nil {
		return f.run(ctx, job, tools)
	}
	return Result{Outcome: OutcomeOK, Stdout: []byte("sbo-code-mode-ready\n"), Used: map[string]int64{UsageWallMS: 5}}, nil
}

func (f *fakeExecutor) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.jobs)
}

// baseSettings is an enabled single-tenant configuration with python.
func baseSettings() Settings {
	return Settings{
		Enabled:  true,
		Runtimes: map[string]string{"python": "/usr/bin/python3"},
		Caps: map[string]int64{
			LimitWallMS: 30000, LimitCPUMS: 30000, LimitMemoryBytes: 512 << 20, LimitOutputBytes: 1 << 20, LimitPids: 64,
		},
		MaxToolCalls: 50, MaxCodeBytes: 65536, Host: "linux",
	}
}

// TestExecutorTable: only a backend with an executor is chosen; an allowed
// backend without one answers unavailable.
func TestExecutorTable(t *testing.T) {
	ex := &fakeExecutor{}
	all := []BackendFacts{factsCodespaces, factsE2B, factsOpenShellOr, factsBwrap}
	cases := []struct {
		name      string
		backend   string
		backends  []BackendFacts
		executors map[string]Executor
		host      string
		want      string
		reasonHas string
	}{
		{"only bwrap has an executor: it is chosen past the allowed openshell-org row", "", all, map[string]Executor{"bwrap": ex}, "linux", "bwrap", ""},
		{"an allowed backend without an executor is unavailable", "", []BackendFacts{factsOpenShellOr}, map[string]Executor{"bwrap": ex}, "linux", "", "no allowed backend with an executor"},
		{"an executor on a refused backend is never chosen", "", []BackendFacts{factsE2B}, map[string]Executor{"e2b": ex}, "linux", "", "no allowed backend with an executor"},
		{"configured bwrap", "bwrap", all, map[string]Executor{"bwrap": ex}, "linux", "bwrap", ""},
		{"configured openshell-org has no executor", "openshell-org", all, map[string]Executor{"bwrap": ex}, "linux", "", `backend "openshell-org" has no executor here`},
		{"configured e2b is refused by D-14", "e2b", all, map[string]Executor{"bwrap": ex, "e2b": ex}, "linux", "", "refused by plan decision D-14 (vendor_hosted)"},
		{"configured codespaces is refused by D-14", "codespaces", all, map[string]Executor{"codespaces": ex}, "linux", "", "refused by plan decision D-14 (planned)"},
		{"configured unknown backend", "nope", all, map[string]Executor{"bwrap": ex}, "linux", "", `the configured backend "nope" is unknown`},
		{"a backend not on this host", "", []BackendFacts{factsSeatbelt}, map[string]Executor{"seatbelt": ex}, "linux", "", "no allowed backend with an executor"},
		{"configured backend not on this host", "seatbelt", []BackendFacts{factsSeatbelt}, map[string]Executor{"seatbelt": ex}, "linux", "", "does not run on this host"},
		{"no executor at all (not Linux)", "", all, nil, "macos", "", "no allowed backend with an executor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSettings()
			s.Backend, s.Host = tc.backend, tc.host
			a := Plan(s, tc.backends, tc.executors)
			if a.Backend != tc.want || a.Available != (tc.want != "") {
				t.Fatalf("Plan = %+v, want backend %q", a, tc.want)
			}
			if tc.want == "" && (a.Row != RowNoBackend || !strings.Contains(a.Reason, tc.reasonHas)) {
				t.Fatalf("Plan = %+v, want row %q with reason holding %q", a, RowNoBackend, tc.reasonHas)
			}
		})
	}
}

// TestCodeModeUnavailableRows: one case per availability row, in table
// order; each case also satisfies every later row's condition, so the order
// is what decides.
func TestCodeModeUnavailableRows(t *testing.T) {
	ex := map[string]Executor{"bwrap": &fakeExecutor{}}
	bk := []BackendFacts{factsBwrap}
	cases := []struct {
		row       string
		mutate    func(*Settings)
		backends  []BackendFacts
		reasonHas string
	}{
		{RowPooled, func(s *Settings) {
			s.Pooled, s.Enabled, s.Runtimes, s.ReadinessFailure = true, false, nil, "x"
		}, nil, "your organization's own server"},
		{RowDisabled, func(s *Settings) { s.Enabled, s.Runtimes, s.ReadinessFailure = false, nil, "x" }, nil, "code mode is off"},
		{RowNoBackend, func(s *Settings) { s.Runtimes, s.ReadinessFailure = nil, "x" }, nil, "no allowed backend with an executor"},
		{RowNoRuntime, func(s *Settings) { s.Runtimes, s.ReadinessFailure = map[string]string{"python": ""}, "x" }, bk, "no runtime is configured"},
		{RowReadiness, func(s *Settings) { s.ReadinessFailure = "the python runtime could not be run: boom" }, bk, "the readiness run failed: the python runtime could not be run: boom"},
	}
	if len(cases) != len(availTable) {
		t.Fatalf("%d cases for %d availability rows", len(cases), len(availTable))
	}
	for i, tc := range cases {
		if availTable[i].row != tc.row {
			t.Fatalf("availability row %d is %q, want %q", i, availTable[i].row, tc.row)
		}
		t.Run(tc.row, func(t *testing.T) {
			s := baseSettings()
			tc.mutate(&s)
			a := Plan(s, tc.backends, ex)
			if a.Available || a.Row != tc.row || !strings.Contains(a.Reason, tc.reasonHas) || a.Backend != "" {
				t.Fatalf("Plan = %+v, want row %q with reason holding %q", a, tc.row, tc.reasonHas)
			}
			svc := New(s, tc.backends, ex, nil)
			if ok, why := svc.Available("org-1"); ok || why != a.Reason {
				t.Fatalf("Available = (%v, %q), want (false, %q)", ok, why, a.Reason)
			}
			_, err := svc.Execute(context.Background(), Request{Org: "org-1", ExecID: "e1", Code: []byte("print(1)")}, nil)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Execute err = %v, want ErrUnavailable", err)
			}
		})
	}
	t.Run("available", func(t *testing.T) {
		a := Plan(baseSettings(), bk, ex)
		if !a.Available || a.Row != "" || a.Reason != "" || a.Backend != "bwrap" || !reflect.DeepEqual(a.Runtimes, []string{"python"}) {
			t.Fatalf("Plan = %+v, want available on bwrap with python", a)
		}
	})
}

// recCall is one Recorder call a fakeRecorder saw.
type recCall struct {
	method  string
	org     string
	execID  string
	runID   string
	backend string
	limits  map[string]int64
	outcome string
}

// fakeRecorder scripts the XL-1 recorder.
type fakeRecorder struct {
	mu        sync.Mutex
	calls     []recCall
	refusal   string
	beginErr  error
	finishErr error
	grant     func(want map[string]int64) map[string]int64
}

func (r *fakeRecorder) Begin(_ context.Context, org, execID, runID, backend string, want map[string]int64) (map[string]int64, string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, recCall{method: "Begin", org: org, execID: execID, runID: runID, backend: backend, limits: copyMap(want)})
	r.mu.Unlock()
	if r.beginErr != nil {
		return nil, "", r.beginErr
	}
	if r.refusal != "" {
		return nil, r.refusal, nil
	}
	if r.grant != nil {
		return r.grant(want), "", nil
	}
	return want, "", nil
}

func (r *fakeRecorder) Finish(_ context.Context, org, execID string, used map[string]int64, outcome string) error {
	r.mu.Lock()
	r.calls = append(r.calls, recCall{method: "Finish", org: org, execID: execID, limits: copyMap(used), outcome: outcome})
	r.mu.Unlock()
	return r.finishErr
}

func (r *fakeRecorder) methods() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		out = append(out, c.method)
	}
	return out
}

func (r *fakeRecorder) last() recCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}

// newSvc builds an available Service over a fake executor and recorder.
func newSvc(t *testing.T, ex *fakeExecutor, rec Recorder) *Service {
	t.Helper()
	svc := New(baseSettings(), []BackendFacts{factsBwrap}, map[string]Executor{"bwrap": ex}, rec)
	if ok, why := svc.Available(""); !ok {
		t.Fatalf("service unavailable: %s", why)
	}
	return svc
}

func req() Request {
	return Request{Org: "org-1", ExecID: "exec-1", RunID: "run-7", Code: []byte("print(1)")}
}

// TestExecuteCodeRefusalRunsNothing: a refusing recorder: the executor is
// never called and Finish never called.
func TestExecuteCodeRefusalRunsNothing(t *testing.T) {
	ex := &fakeExecutor{}
	rec := &fakeRecorder{refusal: "exec_run_killed"}
	exec, err := newSvc(t, ex, rec).Execute(context.Background(), req(), nil)
	if err != nil {
		t.Fatalf("Execute err = %v", err)
	}
	if exec.Refusal != "exec_run_killed" || exec.Outcome != OutcomeRefused || exec.Backend != "bwrap" {
		t.Fatalf("Execution = %+v", exec)
	}
	if ex.calls() != 0 {
		t.Fatalf("the executor ran %d times", ex.calls())
	}
	if got := rec.methods(); !reflect.DeepEqual(got, []string{"Begin"}) {
		t.Fatalf("recorder calls = %v, want only Begin", got)
	}
	b := rec.last()
	if b.org != "org-1" || b.execID != "exec-1" || b.runID != "run-7" || b.backend != "bwrap" {
		t.Fatalf("Begin = %+v", b)
	}
}

// TestExecuteCodeStoreErrorFailsClosed: Begin fails: ErrRecorder, the
// executor never runs, no Finish.
func TestExecuteCodeStoreErrorFailsClosed(t *testing.T) {
	ex := &fakeExecutor{}
	store := errors.New("pg: connection refused")
	rec := &fakeRecorder{beginErr: store}
	_, err := newSvc(t, ex, rec).Execute(context.Background(), req(), nil)
	if !errors.Is(err, ErrRecorder) || !errors.Is(err, store) {
		t.Fatalf("Execute err = %v, want ErrRecorder wrapping the store error", err)
	}
	if ex.calls() != 0 {
		t.Fatalf("the executor ran %d times", ex.calls())
	}
	if got := rec.methods(); !reflect.DeepEqual(got, []string{"Begin"}) {
		t.Fatalf("recorder calls = %v, want only Begin", got)
	}
}

// TestFinishAlwaysCalled: every outcome, an outcome outside the five and an
// executor error each call Finish exactly once with the outcome and used.
func TestFinishAlwaysCalled(t *testing.T) {
	runErr := errors.New("bwrap vanished")
	cases := []struct {
		name    string
		res     Result
		err     error
		outcome string
		used    map[string]int64
	}{
		{"ok", Result{Outcome: OutcomeOK, Used: map[string]int64{UsageWallMS: 40, UsageOutputBytes: 3}}, nil, OutcomeOK, map[string]int64{UsageWallMS: 40, UsageOutputBytes: 3}},
		{"error", Result{Outcome: OutcomeError, Used: map[string]int64{UsageWallMS: 41}}, nil, OutcomeError, map[string]int64{UsageWallMS: 41}},
		{"timeout", Result{Outcome: OutcomeTimeout, Used: map[string]int64{UsageWallMS: 30000}}, nil, OutcomeTimeout, map[string]int64{UsageWallMS: 30000}},
		{"killed", Result{Outcome: OutcomeKilled, Used: map[string]int64{UsageWallMS: 12}}, nil, OutcomeKilled, map[string]int64{UsageWallMS: 12}},
		{"refused by the executor", Result{Outcome: OutcomeRefused}, nil, OutcomeRefused, map[string]int64{}},
		{"an outcome outside the five is error", Result{Outcome: "exploded", Used: map[string]int64{UsageWallMS: 1}}, nil, OutcomeError, map[string]int64{UsageWallMS: 1}},
		{"an executor error is error with what was measured", Result{Used: map[string]int64{UsageWallMS: 7}}, runErr, OutcomeError, map[string]int64{UsageWallMS: 7}},
		{"a usage key outside C3-4 or negative is dropped", Result{Outcome: OutcomeOK, Used: map[string]int64{UsageWallMS: 2, "disk": 9, UsageCPUMS: -1}}, nil, OutcomeOK, map[string]int64{UsageWallMS: 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := &fakeExecutor{run: func(context.Context, Job, Tools) (Result, error) { return tc.res, tc.err }}
			rec := &fakeRecorder{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			exec, err := newSvc(t, ex, rec).Execute(ctx, req(), nil)
			if (tc.err != nil) != (err != nil) || (tc.err != nil && (!errors.Is(err, ErrExecutor) || !errors.Is(err, tc.err))) {
				t.Fatalf("Execute err = %v, want %v", err, tc.err)
			}
			if got := rec.methods(); !reflect.DeepEqual(got, []string{"Begin", "Finish"}) {
				t.Fatalf("recorder calls = %v, want Begin then Finish", got)
			}
			f := rec.last()
			if f.outcome != tc.outcome || !reflect.DeepEqual(f.limits, tc.used) || f.org != "org-1" || f.execID != "exec-1" {
				t.Fatalf("Finish = %+v, want outcome %q used %v", f, tc.outcome, tc.used)
			}
			if exec.Outcome != tc.outcome || exec.Result.Outcome != tc.outcome {
				t.Fatalf("Execution outcome = %q / %q, want %q", exec.Outcome, exec.Result.Outcome, tc.outcome)
			}
		})
	}
	t.Run("a Finish failure is recorded, not returned", func(t *testing.T) {
		ferr := errors.New("finish failed")
		rec := &fakeRecorder{finishErr: ferr}
		exec, err := newSvc(t, &fakeExecutor{}, rec).Execute(context.Background(), req(), nil)
		if err != nil || !errors.Is(exec.FinishErr, ferr) {
			t.Fatalf("Execute = (%+v, %v), want FinishErr set and nil error", exec, err)
		}
	})
	t.Run("Finish runs on a context the caller's cancellation does not reach", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var finishCtxErr error
		rec := &ctxRecorder{onFinish: func(c context.Context) { finishCtxErr = c.Err() }}
		ex := &fakeExecutor{run: func(context.Context, Job, Tools) (Result, error) {
			cancel()
			return Result{Outcome: OutcomeKilled}, nil
		}}
		if _, err := newSvc(t, ex, rec).Execute(ctx, req(), nil); err != nil {
			t.Fatal(err)
		}
		if finishCtxErr != nil {
			t.Fatalf("Finish context err = %v, want nil", finishCtxErr)
		}
	})
}

// ctxRecorder reports the context Finish got.
type ctxRecorder struct {
	NopRecorder
	onFinish func(context.Context)
}

func (r *ctxRecorder) Finish(ctx context.Context, _, _ string, _ map[string]int64, _ string) error {
	r.onFinish(ctx)
	return nil
}

// TestGrantedClampedToWant: want is the caps lowered by the request; what the
// recorder grants may lower it, never raise it.
func TestGrantedClampedToWant(t *testing.T) {
	// defaulted is m over the backend default of every limit.
	defaulted := func(m map[string]int64) map[string]int64 {
		out := DefaultCaps()
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name    string
		limits  map[string]int64
		caps    map[string]int64
		grant   func(map[string]int64) map[string]int64
		want    map[string]int64
		granted map[string]int64
	}{
		{
			name:    "no request limits: want is the caps (the backend default for the rest)",
			caps:    map[string]int64{LimitWallMS: 20000, LimitOutputBytes: 1000},
			want:    defaulted(map[string]int64{LimitWallMS: 20000, LimitOutputBytes: 1000}),
			granted: defaulted(map[string]int64{LimitWallMS: 20000, LimitOutputBytes: 1000}),
		},
		{
			name:    "the request lowers; a higher ask or 0 keeps the cap",
			limits:  map[string]int64{LimitWallMS: 5000, LimitOutputBytes: 99999, LimitPids: 0},
			caps:    map[string]int64{LimitWallMS: 30000, LimitOutputBytes: 1000, LimitPids: 32},
			want:    defaulted(map[string]int64{LimitWallMS: 5000, LimitOutputBytes: 1000, LimitPids: 32}),
			granted: defaulted(map[string]int64{LimitWallMS: 5000, LimitOutputBytes: 1000, LimitPids: 32}),
		},
		{
			name:    "a cap of 0 or absent is the backend default, which the request can lower",
			limits:  map[string]int64{LimitCPUMS: 100, LimitMemoryBytes: 100},
			caps:    map[string]int64{LimitWallMS: 30000, LimitCPUMS: 0},
			want:    defaulted(map[string]int64{LimitWallMS: 30000, LimitCPUMS: 100, LimitMemoryBytes: 100}),
			granted: defaulted(map[string]int64{LimitWallMS: 30000, LimitCPUMS: 100, LimitMemoryBytes: 100}),
		},
		{
			name:    "a request above a defaulted cap keeps the default",
			limits:  map[string]int64{LimitMemoryBytes: 1 << 40, LimitPids: 100000, LimitCPUMS: 1 << 40},
			caps:    map[string]int64{LimitMemoryBytes: 0, LimitPids: 0, LimitCPUMS: 0},
			want:    DefaultCaps(),
			granted: DefaultCaps(),
		},
		{
			name: "the recorder lowers one, raises another, invents a key and omits one",
			caps: map[string]int64{LimitWallMS: 30000, LimitOutputBytes: 1000, LimitPids: 64},
			grant: func(map[string]int64) map[string]int64 {
				return map[string]int64{LimitWallMS: 100, LimitOutputBytes: 5000, LimitCPUMS: 250, "disk_bytes": 1}
			},
			want:    defaulted(map[string]int64{LimitWallMS: 30000, LimitOutputBytes: 1000, LimitPids: 64}),
			granted: defaulted(map[string]int64{LimitWallMS: 100, LimitOutputBytes: 1000, LimitPids: 64, LimitCPUMS: 250}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSettings()
			s.Caps = tc.caps
			ex := &fakeExecutor{}
			rec := &fakeRecorder{grant: tc.grant}
			svc := New(s, []BackendFacts{factsBwrap}, map[string]Executor{"bwrap": ex}, rec)
			r := req()
			r.Limits = tc.limits
			exec, err := svc.Execute(context.Background(), r, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := rec.calls[0].limits; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("want passed to Begin = %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(ex.jobs[0].Granted, tc.granted) || !reflect.DeepEqual(exec.Granted, tc.granted) {
				t.Fatalf("job granted = %v, execution granted = %v, want %v", ex.jobs[0].Granted, exec.Granted, tc.granted)
			}
		})
	}
	t.Run("a granted limit of 0 runs nothing and settles refused", func(t *testing.T) {
		ex := &fakeExecutor{}
		rec := &fakeRecorder{grant: func(map[string]int64) map[string]int64 { return map[string]int64{LimitWallMS: 0} }}
		exec, err := newSvc(t, ex, rec).Execute(context.Background(), req(), nil)
		if err != nil || exec.Outcome != OutcomeRefused || exec.Refusal != RefusalLimitInvalid {
			t.Fatalf("Execute = (%+v, %v)", exec, err)
		}
		if ex.calls() != 0 {
			t.Fatal("the executor ran")
		}
		if got := rec.methods(); !reflect.DeepEqual(got, []string{"Begin", "Finish"}) || rec.last().outcome != OutcomeRefused {
			t.Fatalf("recorder calls = %v (last %+v), want Begin then Finish refused", got, rec.last())
		}
	})
}

// TestExecuteInvalidRequest: each validation row refuses before Begin.
func TestExecuteInvalidRequest(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Request)
		has    string
	}{
		{"code over max_code_bytes", func(r *Request) { r.Code = make([]byte, 65537) }, "max_code_bytes"},
		{"a runtime not configured", func(r *Request) { r.Runtime = "node" }, `runtime "node" is not configured`},
		{"a limit name outside C3-4", func(r *Request) { r.Limits = map[string]int64{"disk_bytes": 1} }, `"disk_bytes" is not a limit name`},
		{"a usage name is not a limit name", func(r *Request) { r.Limits = map[string]int64{UsageMemoryPeakBytes: 1} }, "is not a limit name"},
		{"a negative limit", func(r *Request) { r.Limits = map[string]int64{LimitWallMS: -1} }, "wall_ms is negative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := &fakeExecutor{}
			rec := &fakeRecorder{}
			r := req()
			tc.mutate(&r)
			_, err := newSvc(t, ex, rec).Execute(context.Background(), r, nil)
			if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), tc.has) {
				t.Fatalf("Execute err = %v, want ErrInvalidRequest holding %q", err, tc.has)
			}
			if ex.calls() != 0 || len(rec.methods()) != 0 {
				t.Fatalf("something ran: executor %d, recorder %v", ex.calls(), rec.methods())
			}
		})
	}
	t.Run("an empty runtime is python", func(t *testing.T) {
		ex := &fakeExecutor{}
		if _, err := newSvc(t, ex, nil).Execute(context.Background(), req(), nil); err != nil {
			t.Fatal(err)
		}
		if ex.jobs[0].Runtime != DefaultRuntime || ex.jobs[0].MaxToolCalls != 50 {
			t.Fatalf("job = %+v", ex.jobs[0])
		}
	})
}

// fakeTools records nested calls.
type fakeTools struct {
	mu    sync.Mutex
	names []string
}

func (f *fakeTools) Call(_ context.Context, name string, _ json.RawMessage) ToolResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names = append(f.names, name)
	return ToolResult{Result: json.RawMessage(`{"ok":true}`)}
}

func (f *fakeTools) Search(context.Context, string, int) json.RawMessage {
	return json.RawMessage(`[{"name":"a"}]`)
}

// TestToolCallLimit: past max_tool_calls a call answers tool_call_limit and
// is not forwarded; searches are not counted.
func TestToolCallLimit(t *testing.T) {
	var answers []ToolResult
	ex := &fakeExecutor{run: func(ctx context.Context, _ Job, tools Tools) (Result, error) {
		for i := 0; i < 4; i++ {
			tools.Search(ctx, "q", 5)
			answers = append(answers, tools.Call(ctx, "t", json.RawMessage(`{}`)))
		}
		return Result{Outcome: OutcomeOK}, nil
	}}
	s := baseSettings()
	s.MaxToolCalls = 2
	svc := New(s, []BackendFacts{factsBwrap}, map[string]Executor{"bwrap": ex}, nil)
	ft := &fakeTools{}
	exec, err := svc.Execute(context.Background(), req(), ft)
	if err != nil {
		t.Fatal(err)
	}
	if len(ft.names) != 2 || exec.Result.ToolCalls != 2 {
		t.Fatalf("forwarded %v, ToolCalls %d, want 2 each", ft.names, exec.Result.ToolCalls)
	}
	for i, a := range answers {
		limited := a.ErrorCode == ToolCallLimitCode
		if limited != (i >= 2) {
			t.Fatalf("answer %d = %+v", i, a)
		}
	}
	t.Run("no tools: a call answers unavailable", func(t *testing.T) {
		ex := &fakeExecutor{run: func(ctx context.Context, _ Job, tools Tools) (Result, error) {
			if r := tools.Call(ctx, "t", nil); r.ErrorCode != ToolsUnavailableCode {
				t.Errorf("call = %+v", r)
			}
			if got := string(tools.Search(ctx, "q", 1)); got != "[]" {
				t.Errorf("search = %s", got)
			}
			return Result{Outcome: OutcomeOK}, nil
		}}
		if _, err := newSvc(t, ex, nil).Execute(context.Background(), req(), nil); err != nil {
			t.Fatal(err)
		}
	})
}

// TestNopRecorder: grants want unchanged and as a copy, refuses nothing, and
// its Finish returns nil.
func TestNopRecorder(t *testing.T) {
	want := map[string]int64{LimitWallMS: 10, LimitPids: 3}
	granted, refusal, err := NopRecorder{}.Begin(context.Background(), "o", "e", "r", "bwrap", want)
	if err != nil || refusal != "" || !reflect.DeepEqual(granted, want) {
		t.Fatalf("Begin = (%v, %q, %v)", granted, refusal, err)
	}
	granted[LimitWallMS] = 99
	if want[LimitWallMS] != 10 {
		t.Fatal("NopRecorder.Begin returned want itself, not a copy")
	}
	if err := (NopRecorder{}).Finish(context.Background(), "o", "e", map[string]int64{UsageWallMS: 1}, OutcomeOK); err != nil {
		t.Fatalf("Finish = %v", err)
	}
	ex := &fakeExecutor{}
	exec, err := New(baseSettings(), []BackendFacts{factsBwrap}, map[string]Executor{"bwrap": ex}, nil).Execute(context.Background(), req(), nil)
	if err != nil || exec.Outcome != OutcomeOK || !reflect.DeepEqual(exec.Granted, EffectiveCaps(baseSettings().Caps)) {
		t.Fatalf("Execute with a nil recorder = (%+v, %v)", exec, err)
	}
}

// TestXL1VocabularyPinned pins the constants to the C3-3 / C3-4 text and the
// Recorder's method set to exactly Begin and Finish with the C3-3
// signatures.
func TestXL1VocabularyPinned(t *testing.T) {
	if got := strings.Join(LimitNames(), ", "); got != "wall_ms, cpu_ms, memory_bytes, output_bytes, pids" {
		t.Errorf("limits = %s", got)
	}
	if got := strings.Join(UsageNames(), ", "); got != "wall_ms, cpu_ms, memory_peak_bytes, output_bytes, egress_bytes, startup_ms" {
		t.Errorf("usage = %s", got)
	}
	if got := strings.Join(Outcomes(), ", "); got != "ok, error, timeout, killed, refused" {
		t.Errorf("outcomes = %s", got)
	}
	if RefusalLimitInvalid != "exec_limit_invalid" || RefusalBackendUnknown != "exec_backend_unknown" || CodeUnavailable != "code_mode_unavailable" {
		t.Error("refusal strings drifted from C3-6")
	}
	rt := reflect.TypeOf((*Recorder)(nil)).Elem()
	var names []string
	for i := 0; i < rt.NumMethod(); i++ {
		names = append(names, rt.Method(i).Name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"Begin", "Finish"}) {
		t.Fatalf("Recorder methods = %v", names)
	}
	ctxT := reflect.TypeOf((*context.Context)(nil)).Elem()
	strT, mapT, errT := reflect.TypeOf(""), reflect.TypeOf(map[string]int64(nil)), reflect.TypeOf((*error)(nil)).Elem()
	begin, _ := rt.MethodByName("Begin")
	wantBegin := reflect.FuncOf([]reflect.Type{ctxT, strT, strT, strT, strT, mapT}, []reflect.Type{mapT, strT, errT}, false)
	if begin.Type != wantBegin {
		t.Errorf("Begin = %v, want %v", begin.Type, wantBegin)
	}
	finish, _ := rt.MethodByName("Finish")
	wantFinish := reflect.FuncOf([]reflect.Type{ctxT, strT, strT, mapT, strT}, []reflect.Type{errT}, false)
	if finish.Type != wantFinish {
		t.Errorf("Finish = %v, want %v", finish.Type, wantFinish)
	}
}

// TestReadiness: one case per readiness answer.
func TestReadiness(t *testing.T) {
	bk := []BackendFacts{factsBwrap}
	cases := []struct {
		name string
		run  func(context.Context, Job, Tools) (Result, error)
		mut  func(*Settings)
		has  string
	}{
		{"passes", nil, nil, ""},
		{"nothing to check while unavailable", func(context.Context, Job, Tools) (Result, error) {
			t.Fatal("ran while unavailable")
			return Result{}, nil
		}, func(s *Settings) { s.Enabled = false }, ""},
		{"an executor error", func(context.Context, Job, Tools) (Result, error) { return Result{}, errors.New("no bwrap") }, nil, "the python runtime could not be run: no bwrap"},
		{"a failed outcome", func(context.Context, Job, Tools) (Result, error) {
			return Result{Outcome: OutcomeRefused, Detail: "isolation could not be applied"}, nil
		}, nil, "ended refused (isolation could not be applied)"},
		{"a wrong answer", func(context.Context, Job, Tools) (Result, error) {
			return Result{Outcome: OutcomeOK, Stdout: []byte("hi")}, nil
		}, nil, "did not print its expected answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSettings()
			s.ReadinessFailure = "stale"
			if tc.mut != nil {
				tc.mut(&s)
			}
			ex := &fakeExecutor{run: tc.run}
			got := Readiness(context.Background(), s, bk, map[string]Executor{"bwrap": ex})
			if (tc.has == "") != (got == "") || !strings.Contains(got, tc.has) {
				t.Fatalf("Readiness = %q, want %q", got, tc.has)
			}
		})
	}
	t.Run("the wall cap is lowered, the other caps kept, nothing booked", func(t *testing.T) {
		ex := &fakeExecutor{}
		if got := Readiness(context.Background(), baseSettings(), bk, map[string]Executor{"bwrap": ex}); got != "" {
			t.Fatal(got)
		}
		g := ex.jobs[0].Granted
		if g[LimitWallMS] != ReadinessWallMS || g[LimitMemoryBytes] != 512<<20 || ex.jobs[0].Org != "" {
			t.Fatalf("readiness job = %+v", ex.jobs[0])
		}
	})
}

// TestDefaultCapsCoverEveryLimit (W3-FIX-C item 4): the default table has
// one row per C3-4 limit name, each above 0, and nothing else.
func TestDefaultCapsCoverEveryLimit(t *testing.T) {
	d := DefaultCaps()
	if len(d) != len(LimitNames()) {
		t.Fatalf("DefaultCaps has %d rows, want one per limit name %v", len(d), LimitNames())
	}
	for _, k := range LimitNames() {
		if d[k] <= 0 {
			t.Errorf("%s: default %d, want above 0", k, d[k])
		}
	}
}

// TestZeroCapIsBackendDefault (W3-FIX-C item 4): one case per limit: a cap
// of 0, or an absent one, takes the backend default in the service's caps,
// in what Begin is asked for and in what the executor runs under, never
// unlimited.
func TestZeroCapIsBackendDefault(t *testing.T) {
	for _, k := range LimitNames() {
		for _, shape := range []string{"zero", "absent"} {
			t.Run(k+"/"+shape, func(t *testing.T) {
				s := baseSettings()
				if shape == "zero" {
					s.Caps[k] = 0
				} else {
					delete(s.Caps, k)
				}
				ex := &fakeExecutor{}
				rec := &fakeRecorder{}
				svc := New(s, []BackendFacts{factsBwrap}, map[string]Executor{"bwrap": ex}, rec)
				want := DefaultCaps()[k]
				if got := svc.Caps()[k]; got != want {
					t.Fatalf("Caps()[%s] = %d, want the backend default %d", k, got, want)
				}
				if _, err := svc.Execute(context.Background(), req(), nil); err != nil {
					t.Fatal(err)
				}
				if got := rec.calls[0].limits[k]; got != want {
					t.Fatalf("Begin want[%s] = %d, want %d", k, got, want)
				}
				if got, ok := ex.jobs[0].Granted[k]; !ok || got != want {
					t.Fatalf("job granted[%s] = %d (present %v), want %d", k, got, ok, want)
				}
			})
		}
	}
}
