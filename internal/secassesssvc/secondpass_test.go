package secassesssvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The orchestration of the pen test's second pass: the decision table, the
// daemon's pass over a run folder, the developer's own start and the view the
// run page reads. The gate itself is held by internal/secassess (gate_test.go).

// spWorld is one run, its project folder and the ports the pass reads.
type spWorld struct {
	t     *testing.T
	runs  *Store
	root  string
	id    string
	now   time.Time
	live  bool
	sent  []string
	fail  error
	ports Ports
}

const spID = "0123456789abcdef"

// spOpts shape one run: what the log holds and what the agent wrote.
type spOpts struct {
	// perCat is how many answered requests each category got.
	perCat map[string]int
	// budget is the request cap in probe.json.
	budget int
	// noFirstPass leaves the report and the assessment file unwritten.
	noFirstPass bool
	// noisy leaves the files modified a moment ago; otherwise five minutes ago.
	noisy bool
	// mode is the recorded second pass mode.
	mode string
	// minutesIn is how long ago the run was confirmed.
	minutesIn int
	// claims is the coverage rows of the agent's assessment.json, by category.
	claims map[string]string
	// helper is the run's helper mode (default on).
	helper string
}

func newSPWorld(t *testing.T, o spOpts) *spWorld {
	t.Helper()
	w := &spWorld{t: t, root: t.TempDir(), id: spID, now: time.Now().UTC().Truncate(time.Second), live: true}
	w.runs = New(filepath.Join(t.TempDir(), Filename))
	if o.minutesIn == 0 {
		o.minutesIn = 10
	}
	if o.budget == 0 {
		o.budget = 600
	}
	if o.mode == "" {
		o.mode = secassess.SecondPassModeOn
	}
	if o.helper == "" {
		o.helper = secassess.HelperOn
	}
	dir := filepath.Join(w.root, ".observer", "assessments", w.id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"schema":"%s","run_id":"%s","origin":"http://127.0.0.1:3000","budget":%d,"pace_rps":5,"max_bytes":65536}`+"\n", secassess.ProbeConfigSchema, w.id, o.budget)
	spWrite(t, filepath.Join(dir, "probe.json"), cfg)
	var log strings.Builder
	n := 0
	base := w.now.Add(-time.Duration(o.minutesIn) * time.Minute)
	for cat, count := range o.perCat {
		for i := 0; i < count; i++ {
			n++
			line, _ := json.Marshal(secassess.ProbeRecord{
				V: secassess.ProbeRecordVersion, ID: fmt.Sprintf("p%d", n), TS: base.Add(time.Duration(n) * time.Second).Format("2006-01-02T15:04:05.000Z"),
				Role: "attack", WSTG: cat, Method: "GET", Path: fmt.Sprintf("/r%d", n), ReqHeaders: []secassess.ProbeHeader{}, Sent: true, Status: 200,
				RespHeaders: []secassess.ProbeHeader{}, Cost: 1,
			})
			log.Write(line)
			log.WriteByte('\n')
		}
	}
	spWrite(t, filepath.Join(dir, "probes.jsonl"), log.String())
	if !o.noFirstPass {
		var cov []string
		for cat, st := range o.claims {
			cov = append(cov, fmt.Sprintf(`{"category":"%s","status":"%s"}`, cat, st))
		}
		model := fmt.Sprintf(`{"schema":"observer.pentest.v1","run_id":"%s","target":{"start":{"started":true}},"coverage":[%s],"findings":[{"id":"f1","title":"Login bypass","category":"ATHN","rating":{"likelihood":4,"impact":4}}]}`, w.id, strings.Join(cov, ","))
		spWrite(t, filepath.Join(dir, "assessment.json"), model)
		spWrite(t, filepath.Join(dir, "report.md"), "# Report\n")
	}
	when := w.now.Add(-5 * time.Minute)
	if o.noisy {
		when = w.now.Add(-5 * time.Second)
	}
	for _, f := range []string{"probes.jsonl", "assessment.json", "report.md"} {
		_ = os.Chtimes(filepath.Join(dir, f), when, when)
	}
	run := Run{
		ID: w.id, Kind: "pentest_local", Tool: "claude-code", ProjectRootHash: "ph", Handle: "h-1", Phase: PhaseStarted,
		ConfirmedAt: w.now.Add(-time.Duration(o.minutesIn) * time.Minute), TimeBoxMinutes: 45, Helper: o.helper, SecondPassMode: o.mode,
	}
	if _, err := w.runs.Record(run, run.ConfirmedAt); err != nil {
		t.Fatal(err)
	}
	w.ports = Ports{
		Now:      func() time.Time { return w.now },
		Terminal: func(string) (bool, string, float64) { return w.live, "", 0 },
		SecondPass: &SecondPassPorts{
			Root: func(context.Context, Run) string { return w.root },
			Send: func(_, text string) error {
				if w.fail != nil {
					return w.fail
				}
				w.sent = append(w.sent, text)
				return nil
			},
		},
	}
	return w
}

func spWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *spWorld) run() Run {
	r, _ := w.runs.Get(w.id)
	return r
}

// thinLog is a log where only INPV and ATHZ have enough requests (the bar of a
// 600 request, 45 minute run over 12 categories is 9).
var thinLog = map[string]int{"INPV": 20, "ATHZ": 20}

// floorLog is the shape of the 2026-12-17 benchmark runs: every category at
// exactly the old floor of 3 requests, most of the budget and time left.
var floorLog = map[string]int{"INFO": 3, "CONF": 3, "IDNT": 3, "ATHN": 3, "ATHZ": 3, "SESS": 3, "INPV": 3, "ERRH": 3, "CRYP": 3, "BUSL": 3, "CLNT": 3, "APIT": 3}

// TestSecondPassStartsWhenTheAgentStopsEarly: the agent wrote its report, went
// quiet, and time, requests and thin categories are left: the pass types the
// task once, records it, and never types it again.
func TestSecondPassStartsWhenTheAgentStopsEarly(t *testing.T) {
	w := newSPWorld(t, spOpts{perCat: thinLog})
	if n := Reconcile(context.Background(), w.runs, w.ports); n == 0 {
		t.Error("the pass reported no change")
	}
	if len(w.sent) != 1 {
		t.Fatalf("the task was typed %d times", len(w.sent))
	}
	// One plain line is typed; the task itself is in the run folder.
	if w.sent[0] != secassess.SecondPassTypedLine(spID) || strings.ContainsAny(w.sent[0], "\r\n\x1b") {
		t.Errorf("typed %q", w.sent[0])
	}
	task, err := os.ReadFile(filepath.Join(w.root, ".observer", "assessments", spID, secassess.SecondPassFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SECOND PASS for run " + spID, "SESS Session management: 0 of 9 logged requests", "f1 [ATHN, high] Login bypass", "560 of 600 requests are left"} {
		if !strings.Contains(string(task), want) {
			t.Errorf("the task lacks %q:\n%s", want, task)
		}
	}
	rec := w.run().SecondPass
	if rec == nil || rec.State != secassess.SecondPassRan || rec.By != secassess.SecondPassByObserver || rec.RequestsLeft != 560 || rec.MinutesLeft != 35 || len(rec.Categories) != 10 {
		t.Fatalf("record: %+v", rec)
	}
	w.now = w.now.Add(10 * time.Minute)
	Reconcile(context.Background(), w.runs, w.ports)
	if len(w.sent) != 1 {
		t.Errorf("the task was typed again: %d times", len(w.sent))
	}
}

// TestSecondPassWaits: the cases where the pass does nothing while the terminal
// is open (and writes nothing down).
func TestSecondPassWaits(t *testing.T) {
	cases := []struct {
		name string
		o    spOpts
	}{
		{"the agent is still writing", spOpts{perCat: thinLog, noisy: true}},
		{"the setting is off for the run", spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff}},
		{"the first pass is not written", spOpts{perCat: thinLog, noFirstPass: true}},
		{"nothing is thin", spOpts{perCat: map[string]int{"INFO": 9, "CONF": 9, "IDNT": 9, "ATHN": 9, "ATHZ": 9, "SESS": 9, "INPV": 9, "ERRH": 9, "CRYP": 9, "BUSL": 9, "CLNT": 9, "APIT": 9}}},
		{"little time is left", spOpts{perCat: thinLog, minutesIn: 40}},
		{"the budget is spent", spOpts{perCat: thinLog, budget: 40}},
		{"too few requests are left", spOpts{perCat: thinLog, budget: 99}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newSPWorld(t, c.o)
			Reconcile(context.Background(), w.runs, w.ports)
			if len(w.sent) != 0 || w.run().SecondPass != nil {
				t.Errorf("typed %d times, record %+v", len(w.sent), w.run().SecondPass)
			}
		})
	}
}

// TestSecondPassRecordsWhyNoneRan: when the run ends, the page can say why no
// second pass ran, with the facts as of the end.
func TestSecondPassRecordsWhyNoneRan(t *testing.T) {
	cases := []struct {
		name   string
		o      spOpts
		mutate func(w *spWorld)
		why    string
	}{
		{"covered", spOpts{perCat: map[string]int{"INFO": 9, "CONF": 9, "IDNT": 9, "ATHN": 9, "ATHZ": 9, "SESS": 9, "INPV": 9, "ERRH": 9, "CRYP": 9, "BUSL": 9, "CLNT": 9, "APIT": 9}}, nil, secassess.GateWhyCovered},
		{"budget spent", spOpts{perCat: thinLog, budget: 40}, nil, secassess.GateWhyBudgetSpent},
		{"little room", spOpts{perCat: thinLog, minutesIn: 40}, nil, secassess.GateWhyLittleRoom},
		{"setting off", spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff}, nil, secassess.SecondPassWhyOff},
		{"no first pass", spOpts{perCat: thinLog, noFirstPass: true}, nil, secassess.SecondPassWhyNoReport},
		{"stopped", spOpts{perCat: thinLog}, func(w *spWorld) {
			_, _, _ = w.runs.Mutate(w.id, func(r *Run) error { r.EndWhy = secassess.EndStopped; return nil })
		}, secassess.SecondPassWhyStopped},
		{"terminal closed", spOpts{perCat: thinLog}, nil, secassess.SecondPassWhyTerminalClosed},
		{"no request log", spOpts{perCat: thinLog, helper: secassess.HelperOff}, nil, secassess.GateWhyNoLog},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newSPWorld(t, c.o)
			if c.mutate != nil {
				c.mutate(w)
			}
			w.live = false
			Reconcile(context.Background(), w.runs, w.ports)
			r := w.run()
			if r.EndedAt.IsZero() || len(w.sent) != 0 {
				t.Fatalf("ended %v, typed %d times", r.EndedAt, len(w.sent))
			}
			if r.SecondPass == nil || r.SecondPass.State != secassess.SecondPassNotRun || r.SecondPass.Why != c.why {
				t.Errorf("record %+v, want not run for %s", r.SecondPass, c.why)
			}
			v := SecondPassViewFor(w.root, r, w.now)
			if v == nil || v.CanStart || len(v.Words) < 20 {
				t.Errorf("view %+v", v)
			}
		})
	}
}

// TestSecondPassKeepsFirstWriter: an outcome already recorded is never replaced
// by the end pass, and a kind without a second pass is never touched.
func TestSecondPassSkipsWhatItShould(t *testing.T) {
	w := newSPWorld(t, spOpts{perCat: thinLog})
	_, _, _ = w.runs.Mutate(w.id, func(r *Run) error {
		r.SecondPass = &secassess.SecondPass{State: secassess.SecondPassRan, By: secassess.SecondPassByDeveloper}
		return nil
	})
	w.live = false
	Reconcile(context.Background(), w.runs, w.ports)
	if got := w.run().SecondPass; got == nil || got.State != secassess.SecondPassRan {
		t.Errorf("a recorded outcome was replaced: %+v", got)
	}
	w = newSPWorld(t, spOpts{perCat: thinLog})
	_, _, _ = w.runs.Mutate(w.id, func(r *Run) error { r.Kind = "red_team_local"; return nil })
	Reconcile(context.Background(), w.runs, w.ports)
	if len(w.sent) != 0 || w.run().SecondPass != nil {
		t.Errorf("a red team run got a second pass: %d, %+v", len(w.sent), w.run().SecondPass)
	}
	w = newSPWorld(t, spOpts{perCat: thinLog})
	_, _, _ = w.runs.Mutate(w.id, func(r *Run) error { r.SecondPassMode = ""; return nil })
	Reconcile(context.Background(), w.runs, w.ports)
	if len(w.sent) != 0 || w.run().SecondPass != nil {
		t.Errorf("a run made before the second pass got one: %d, %+v", len(w.sent), w.run().SecondPass)
	}
	// The runs list's pass has no second pass ports and must type nothing.
	w = newSPWorld(t, spOpts{perCat: thinLog})
	w.ports.SecondPass = nil
	Reconcile(context.Background(), w.runs, w.ports)
	if len(w.sent) != 0 || w.run().SecondPass != nil {
		t.Errorf("a pass without ports changed the run: %d, %+v", len(w.sent), w.run().SecondPass)
	}
}

// TestSecondPassCouldNotType: a terminal that cannot be typed into is recorded
// once, never retried by the pass, and the developer's own start works after it
// and returns the task when it fails again.
func TestSecondPassCouldNotType(t *testing.T) {
	w := newSPWorld(t, spOpts{perCat: thinLog})
	w.fail = errors.New("no writer")
	ctx := context.Background()
	Reconcile(ctx, w.runs, w.ports)
	rec := w.run().SecondPass
	if rec == nil || rec.State != secassess.SecondPassNotRun || rec.Why != secassess.SecondPassWhyCouldNotType {
		t.Fatalf("record %+v", rec)
	}
	w.fail = nil
	Reconcile(ctx, w.runs, w.ports)
	if len(w.sent) != 0 {
		t.Error("the pass retried by itself")
	}
	out, err := StartSecondPass(ctx, w.runs, w.ports, spID)
	if err != nil || !out.Started || len(w.sent) != 1 {
		t.Fatalf("the developer's start: %+v %v (typed %d)", out, err, len(w.sent))
	}
	if got := w.run().SecondPass; got.State != secassess.SecondPassRan || got.By != secassess.SecondPassByDeveloper {
		t.Errorf("record %+v", got)
	}
	if _, err := StartSecondPass(ctx, w.runs, w.ports, spID); !errors.Is(err, ErrSecondPassAlreadyRan) {
		t.Errorf("a second start: %v", err)
	}
	w2 := newSPWorld(t, spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff})
	w2.fail = errors.New("no writer")
	out, err = StartSecondPass(ctx, w2.runs, w2.ports, spID)
	if !errors.Is(err, ErrSecondPassCouldNotType) || !strings.Contains(out.Prompt, "SECOND PASS for run") {
		t.Errorf("a failed typing returns the task to paste: %v, %q", err, out.Prompt)
	}
}

// TestStartSecondPassRefusals: each reason the developer's start is refused, with
// its own error.
func TestStartSecondPassRefusals(t *testing.T) {
	ctx := context.Background()
	w := newSPWorld(t, spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff})
	if _, err := StartSecondPass(ctx, w.runs, w.ports, "ffffffffffffffff"); !errors.Is(err, ErrUnknownRun) {
		t.Errorf("unknown run: %v", err)
	}
	w.live = false
	if _, err := StartSecondPass(ctx, w.runs, w.ports, spID); !errors.Is(err, ErrSecondPassNotLive) {
		t.Errorf("terminal closed: %v", err)
	}
	w.live = true
	noPorts := w.ports
	noPorts.SecondPass = nil
	if _, err := StartSecondPass(ctx, w.runs, noPorts, spID); !errors.Is(err, ErrSecondPassNoPorts) {
		t.Errorf("no ports: %v", err)
	}
	_, _, _ = w.runs.Mutate(w.id, func(r *Run) error { r.Kind = "red_team_local"; return nil })
	if _, err := StartSecondPass(ctx, w.runs, w.ports, spID); !errors.Is(err, ErrSecondPassUnsupported) {
		t.Errorf("wrong kind: %v", err)
	}
	nf := newSPWorld(t, spOpts{perCat: thinLog, noFirstPass: true, mode: secassess.SecondPassModeOff})
	if _, err := StartSecondPass(ctx, nf.runs, nf.ports, spID); !errors.Is(err, ErrSecondPassNoFirstPass) {
		t.Errorf("no first pass: %v", err)
	}
	done := newSPWorld(t, spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff, budget: 40})
	out, err := StartSecondPass(ctx, done.runs, done.ports, spID)
	if !errors.Is(err, ErrSecondPassNotNeeded) || out.Record.Why != secassess.GateWhyBudgetSpent {
		t.Errorf("nothing to do: %v %+v", err, out.Record)
	}
	if len(w.sent)+len(nf.sent)+len(done.sent) != 0 {
		t.Error("a refused start typed something")
	}
	// With the setting off the developer can still start one.
	ok := newSPWorld(t, spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff, noisy: true})
	if out, err := StartSecondPass(ctx, ok.runs, ok.ports, spID); err != nil || !out.Started {
		t.Errorf("a start with the setting off and a noisy folder: %v %+v", err, out)
	}
}

// TestSecondPassViewFor: what the run page is told, for each state of a live run
// and for an ended one.
func TestSecondPassViewFor(t *testing.T) {
	w := newSPWorld(t, spOpts{perCat: thinLog, mode: secassess.SecondPassModeOff})
	v := SecondPassViewFor(w.root, w.run(), w.now)
	if v == nil || !v.CanStart || v.WhyNot != "" || len(v.Thin) != 10 || v.RequestsLeft != 560 || v.MinutesLeft != 35 || !strings.Contains(v.Words, "The second pass is off for this run") {
		t.Errorf("off, live, room: %+v", v)
	}
	on := newSPWorld(t, spOpts{perCat: thinLog})
	if v = SecondPassViewFor(on.root, on.run(), on.now); v == nil || !v.CanStart || !strings.Contains(v.Words, "A second pass will start by itself") {
		t.Errorf("on, live: %+v", v)
	}
	nf := newSPWorld(t, spOpts{perCat: thinLog, noFirstPass: true})
	if v = SecondPassViewFor(nf.root, nf.run(), nf.now); v.CanStart || !strings.Contains(v.WhyNot, "has not written its report") {
		t.Errorf("no first pass: %+v", v)
	}
	sp := newSPWorld(t, spOpts{perCat: thinLog, budget: 40})
	if v = SecondPassViewFor(sp.root, sp.run(), sp.now); v.CanStart || !strings.Contains(v.WhyNot, "the request budget is spent") {
		t.Errorf("budget spent: %+v", v)
	}
	lg := newSPWorld(t, spOpts{perCat: thinLog, helper: secassess.HelperOff})
	if v = SecondPassViewFor(lg.root, lg.run(), lg.now); v.CanStart || !strings.Contains(v.Words, "no request log") {
		t.Errorf("no log: %+v", v)
	}
	if v = SecondPassViewFor(w.root, Run{Kind: "pentest_local"}, w.now); v != nil {
		t.Errorf("a run made before the second pass has a view: %+v", v)
	}
	if v = SecondPassViewFor(w.root, Run{Kind: "red_team_local", SecondPassMode: "on"}, w.now); v != nil {
		t.Errorf("a red team run has a view: %+v", v)
	}
	if v = SecondPassViewFor("", w.run(), w.now); v.CanStart || !strings.Contains(v.WhyNot, "cannot read this run's project folder") {
		t.Errorf("no folder: %+v", v)
	}
}

// TestSecondPassAutoRows: one case per row of the decision table.
func TestSecondPassAutoRows(t *testing.T) {
	thin := secassess.GateResult{State: secassess.GateNotDone, Why: secassess.GateWhyThin}
	done := secassess.GateResult{State: secassess.GateDone, Why: secassess.GateWhyCovered}
	on, off := Run{SecondPassMode: secassess.SecondPassModeOn}, Run{SecondPassMode: secassess.SecondPassModeOff}
	stopped := Run{SecondPassMode: secassess.SecondPassModeOn, EndWhy: secassess.EndStopped}
	cases := []struct {
		name string
		f    secondPassFacts
		want secondPassDecision
	}{
		{"ended, no first pass", secondPassFacts{run: on, st: SecondPassStanding{Gate: thin}}, secondPassDecision{secondPassRecord, secassess.SecondPassWhyNoReport}},
		{"ended, the gate said done", secondPassFacts{run: on, st: SecondPassStanding{FirstPass: true, Gate: done}}, secondPassDecision{secondPassRecord, secassess.GateWhyCovered}},
		{"ended, the setting was off", secondPassFacts{run: off, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassRecord, secassess.SecondPassWhyOff}},
		{"ended, stopped", secondPassFacts{run: stopped, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassRecord, secassess.SecondPassWhyStopped}},
		{"ended, closed", secondPassFacts{run: on, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassRecord, secassess.SecondPassWhyTerminalClosed}},
		{"live, off", secondPassFacts{run: off, live: true, quiet: true, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassWait, ""}},
		{"live, no first pass", secondPassFacts{run: on, live: true, quiet: true, st: SecondPassStanding{Gate: thin}}, secondPassDecision{secondPassWait, ""}},
		{"live, not quiet", secondPassFacts{run: on, live: true, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassWait, ""}},
		{"live, done", secondPassFacts{run: on, live: true, quiet: true, st: SecondPassStanding{FirstPass: true, Gate: done}}, secondPassDecision{secondPassWait, ""}},
		{"live, start", secondPassFacts{run: on, live: true, quiet: true, st: SecondPassStanding{FirstPass: true, Gate: thin}}, secondPassDecision{secondPassStart, ""}},
	}
	if len(cases) != len(secondPassAuto) {
		t.Errorf("%d cases for %d rows", len(cases), len(secondPassAuto))
	}
	for _, c := range cases {
		if got := decideSecondPass(c.f); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestProbeGateBlock: the gate block is written into probe.json for a kind that
// has one, refused when invalid, absent (the same bytes as before) when not asked
// for, and read back with the budget.
func TestProbeGateBlock(t *testing.T) {
	target, err := secassess.ParseTarget("http://localhost:3000/")
	if err != nil {
		t.Fatal(err)
	}
	in := ProbeInput{RunID: spID, Target: target, Budget: 600, PaceRPS: 5}
	plain, err := in.ConfigBytes()
	if err != nil || strings.Contains(string(plain), "gate") {
		t.Fatalf("plain: %v %s", err, plain)
	}
	in.Gate = &secassess.GateSettings{StartedAt: "2026-12-17T10:00:00Z", TimeBoxMinutes: 45, Categories: []string{"INFO", "SESS"}}
	with, err := in.ConfigBytes()
	if err != nil || !strings.Contains(string(with), `"gate":{"started_at":"2026-12-17T10:00:00Z","time_box_minutes":45,"categories":["INFO","SESS"]}`) {
		t.Fatalf("with: %v %s", err, with)
	}
	root := t.TempDir()
	dir := filepath.Join(root, ".observer", "assessments", spID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteProbeFiles(root, in); err != nil {
		t.Fatal(err)
	}
	budget, gate, ok := ReadProbeBudget(root, spID)
	if !ok || budget != 600 || !gate.Valid() || gate.TimeBoxMinutes != 45 || len(gate.Categories) != 2 {
		t.Errorf("read back: %d %+v %v", budget, gate, ok)
	}
	in.Gate = &secassess.GateSettings{StartedAt: "not a time"}
	if _, err := in.ConfigBytes(); !errors.Is(err, ErrProbeRun) {
		t.Errorf("an invalid gate block: %v", err)
	}
	if _, _, ok := ReadProbeBudget(t.TempDir(), spID); ok {
		t.Error("a folder with no settings read as having a budget")
	}
}

// TestWriteSecondPassTask: the task is written inside the run folder only, a
// second attempt replaces the first, and a link or a missing folder is refused.
func TestWriteSecondPassTask(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, ".observer", "assessments", spID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecondPassTask(root, spID, "first"); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecondPassTask(root, spID, "second"); err != nil {
		t.Fatalf("a second attempt: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, secassess.SecondPassFile))
	if err != nil || string(got) != "second\n" {
		t.Errorf("file %q %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, secassess.SecondPassFile)); fi != nil && fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("mode %v lets others read the task", fi.Mode().Perm())
	}
	// A link where the file goes is refused and nothing is written through it.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.Remove(filepath.Join(dir, secassess.SecondPassFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, secassess.SecondPassFile)); err == nil {
		if err := WriteSecondPassTask(root, spID, "x"); err == nil {
			t.Error("a link at the task file was written through or accepted")
		}
		if _, err := os.Stat(outside); err == nil {
			t.Error("the write reached outside the project")
		}
	}
	for name, c := range map[string]struct{ root, id, text string }{
		"no folder": {t.TempDir(), spID, "x"}, "bad id": {root, "nope", "x"}, "no root": {"", spID, "x"}, "empty text": {root, spID, ""},
	} {
		if err := WriteSecondPassTask(c.root, c.id, c.text); !errors.Is(err, ErrSecondPassWrite) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSecondPassStartsForCategoriesAtTheOldFloor: the fault of the 2026-12-17
// benchmark. Every category at 3 requests, 36 requests of 600 used and 35 of 45
// minutes left is not covered any more: the agent has stopped early, and the pass
// starts, aimed at every category, with the bar in the task.
func TestSecondPassStartsForCategoriesAtTheOldFloor(t *testing.T) {
	w := newSPWorld(t, spOpts{perCat: floorLog})
	Reconcile(context.Background(), w.runs, w.ports)
	if len(w.sent) != 1 {
		t.Fatalf("typed %d times", len(w.sent))
	}
	task, err := os.ReadFile(filepath.Join(w.root, ".observer", "assessments", spID, secassess.SecondPassFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"the bar is 9 logged requests for each test category", "SESS Session management: 3 of 9 logged requests, so about 6 more requests to go"} {
		if !strings.Contains(string(task), want) {
			t.Errorf("the task lacks %q:\n%s", want, task)
		}
	}
	rec := w.run().SecondPass
	if rec == nil || rec.State != secassess.SecondPassRan || len(rec.Categories) != 12 {
		t.Fatalf("record %+v", rec)
	}
	// The view of a live run says the bar the second pass triggers on.
	w = newSPWorld(t, spOpts{perCat: floorLog, noisy: true})
	v := SecondPassViewFor(w.root, w.run(), w.now)
	if v == nil || !v.CanStart || v.Bar != 9 || len(v.Thin) != 12 || !strings.Contains(v.Words, "fewer than 9 logged requests") {
		t.Errorf("view %+v", v)
	}
}
