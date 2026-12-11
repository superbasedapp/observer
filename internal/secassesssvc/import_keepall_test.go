package secassesssvc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// cappedSeam stands for the import every other kind goes through: it records at most
// 1000 results and says so.
type cappedSeam struct {
	calls int
	got   int
}

func (s *cappedSeam) fn(_ context.Context, _ string, data []byte) (Counts, error) {
	s.calls++
	s.got = strings.Count(string(data), `"ruleId"`)
	n := min(s.got, secassess.MaxKeptResults)
	return Counts{Findings: n, New: n, Truncated: s.got > n}, nil
}

// uncappedSeam stands for the import of a run whose findings file the daemon wrote: it
// records every result it is handed.
type uncappedSeam struct {
	calls int
	got   int
}

func (s *uncappedSeam) fn(_ context.Context, _ string, data []byte) (Counts, error) {
	s.calls++
	s.got = strings.Count(string(data), `"ruleId"`)
	return Counts{Findings: s.got, New: s.got}, nil
}

// boxRunWithFindings runs a box job whose scan reports n distinct findings and returns
// the project root and the run it left.
func boxRunWithFindings(t *testing.T, n int) (string, Run) {
	t.Helper()
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		fs := make([]secassess.BoxFinding, 0, n+1)
		for i := 1; i <= n; i++ {
			fs = append(fs, secassess.BoxFinding{Path: "app.py", RuleID: "python.rule-" + fmt.Sprint(i), Level: "warning", Line: 1 + i%8})
		}
		fs = append(fs, boxCanaryRaw(t, in.Nonce))
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Findings: fs})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	return e.root, waitEnded(t, e)
}

// TestBoxImportGoesThroughTheUncappedSeam: a box run of 1500 findings is imported whole
// through the seam that lifts the caps, and never through the capped one. The record
// counts every result and says nothing was left out.
func TestBoxImportGoesThroughTheUncappedSeam(t *testing.T) {
	root, run := boxRunWithFindings(t, 1500)
	capped, uncapped := &cappedSeam{}, &uncappedSeam{}
	rec, err := RunImport(context.Background(), ImportInput{
		ProjectRoot: root, Run: run, Selected: true, Seam: capped.fn, SeamUncapped: uncapped.fn, Now: time.Now(),
	})
	if err != nil || rec.Outcome != string(secassess.ImportDone) {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if capped.calls != 0 || uncapped.calls != 1 || uncapped.got != 1500 {
		t.Fatalf("capped calls %d, uncapped calls %d with %d results; want 0, 1 and 1500", capped.calls, uncapped.calls, uncapped.got)
	}
	if rec.Prepared != 1500 || rec.Findings != 1500 || rec.New != 1500 || rec.Truncated || rec.Dropped != 0 || len(rec.PrepRefused) != 0 {
		t.Fatalf("record = %+v, want 1500 prepared and imported and nothing left out", rec)
	}
}

// TestBoxImportNeedsTheUncappedSeam: a build whose import cannot lift the caps does not
// take a box run in through the capped one (it would keep 1000 of 1500 and say so only
// after): the import is unavailable, the capped seam is never called and the file is
// left where it is.
func TestBoxImportNeedsTheUncappedSeam(t *testing.T) {
	root, run := boxRunWithFindings(t, 1500)
	capped := &cappedSeam{}
	rec, err := RunImport(context.Background(), ImportInput{ProjectRoot: root, Run: run, Selected: true, Seam: capped.fn, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != string(secassess.ImportUnavailable) || rec.Reason != ReasonSeamUnavailable || capped.calls != 0 {
		t.Fatalf("record = %+v, capped calls %d; want unavailable (%s) and no call", rec, capped.calls, ReasonSeamUnavailable)
	}
}

// TestAgentKindImportKeepsItsCap: a kind whose file an agent wrote still goes through
// the capped seam, still keeps at most 1000 results and still says it kept a part, even
// when an uncapped seam is offered. The uncapped seam is the box kind's alone.
func TestAgentKindImportKeepsItsCap(t *testing.T) {
	root := t.TempDir()
	run := Run{ID: svcRun, Kind: string(secassess.PentestLocal), Phase: PhaseStarted, EndedAt: time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)}
	var rs []string
	for i := 0; i < 1500; i++ {
		rs = append(rs, fmt.Sprintf(`{"ruleId":"r%d","level":"error","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}`, i))
	}
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"agent"}},"results":[` + strings.Join(rs, ",") + `]}]}`
	p := secassess.ResultPaths(run.ID)
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p.Dir)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(p.SARIF)), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	capped, uncapped := &cappedSeam{}, &uncappedSeam{}
	rec, err := RunImport(context.Background(), ImportInput{
		ProjectRoot: root, Run: run, Selected: true, Seam: capped.fn, SeamUncapped: uncapped.fn, Now: time.Now(),
	})
	if err != nil || rec.Outcome != string(secassess.ImportDone) {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if uncapped.calls != 0 || capped.calls != 1 || capped.got != secassess.MaxKeptResults {
		t.Fatalf("capped calls %d with %d results, uncapped calls %d; want 1 call with %d results and none uncapped", capped.calls, capped.got, uncapped.calls, secassess.MaxKeptResults)
	}
	if rec.Prepared != secassess.MaxKeptResults || rec.Findings != secassess.MaxKeptResults || !rec.Truncated {
		t.Fatalf("record = %+v, want %d kept and truncated", rec, secassess.MaxKeptResults)
	}
}

// TestBoxStepRecordCountsWhatTheAssemblyDropped: the step record the run view reads
// carries how many reported findings a step did not use, summed from the ones the
// self-tests ignored and the ones refused by reason.
func TestBoxStepRecordCountsWhatTheAssemblyDropped(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		fs := []secassess.BoxFinding{
			{Path: "app.py", RuleID: "python.a", Level: "warning", Line: 1},
			{Path: "app.py", RuleID: "python.b", Level: "warning", Line: 2},
			{Path: "no/such/file.py", RuleID: "python.c", Level: "warning", Line: 3}, // a place the upload does not have
			boxCanaryRaw(t, in.Nonce),
		}
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Findings: fs})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	s := r.Box.Results[0]
	if s.Findings != 2 || s.Dropped != 1 {
		t.Fatalf("step = %+v, want 2 findings kept and 1 not used", s)
	}
}
