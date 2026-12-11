package secassesssvc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

const boxRunID = "3fa9c2d17b0e4a56"

type boxEnv struct {
	runs    *Store
	runners *Runners
	root    string
	deps    BoxDeps
}

func newBoxEnv(t *testing.T, exec func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut) *boxEnv {
	t.Helper()
	e := &boxEnv{runs: New(Path(filepath.Join(t.TempDir(), "observer.db"))), runners: &Runners{}, root: t.TempDir()}
	if err := os.WriteFile(filepath.Join(e.root, "app.py"), []byte("a\nb\nc\nd\ne\nf\ng\nh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.deps = BoxDeps{Runs: e.runs, Runners: e.runners, Execute: exec, Nonce: func() string { return "0123456789abcdef" }}
	return e
}

func (e *boxEnv) launch(steps ...secassess.BoxStep) BoxLaunch {
	return BoxLaunch{
		RunID: boxRunID, ProjectRoot: e.root, ProjectRootHash: "h", ProjectName: "demo", Request: secassess.BoxRequest{}, Steps: steps,
		Row: "zz-fake", Provider: "Fake Sandbox Co", Minutes: 15,
	}
}

func waitEnded(t *testing.T, e *boxEnv) Run {
	t.Helper()
	if !e.runners.Wait(10 * time.Second) {
		t.Fatal("the job did not end")
	}
	r, ok := e.runs.Get(boxRunID)
	if !ok {
		t.Fatal("run not recorded")
	}
	return r
}

func boxCanaryRaw(t *testing.T, nonce string) secassess.BoxFinding {
	t.Helper()
	c, _ := secassess.BoxCanaryFor(secassess.BoxSAST, nonce)
	return secassess.BoxFinding{Path: c.File, RuleID: c.RuleIDs[0], Level: "error", Line: 5}
}

func boxAcceptedPosture() secassess.BoxPostureRecord {
	return secassess.BoxPostureRecord{Network: "none", Isolation: "hw_vm", Accepted: true}
}

func TestBoxJobWritesTheFilesItsOwnWay(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		p := boxAcceptedPosture()
		h.Posture(p)
		h.Upload(8, 16, 1)
		h.Start(secassess.BoxSAST)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Version: "1.30.1", Findings: []secassess.BoxFinding{
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 3, Message: "eval of request input"},
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 99},  // a line the file does not have
			{Path: "ghost.py", RuleID: "python.eval-request-input", Level: "error", Line: 1}, // a file the tree does not have
			boxCanaryRaw(t, in.Nonce),
		}})
		return BoxExecOut{BoxesGone: true, Posture: &p}
	})
	run, err := StartBox(context.Background(), e.launch(secassess.BoxSAST, secassess.BoxSecrets), e.deps)
	if err != nil {
		t.Fatal(err)
	}
	if run.Box == nil || !run.Box.Running() || run.Kind != string(secassess.BoxAssessment) || run.Box.Row != "zz-fake" {
		t.Fatalf("%+v", run)
	}
	r := waitEnded(t, e)
	b := r.Box
	if b.Phase != string(secassess.RunnerEnded) || b.StopWhy != "" || !b.BoxesGone || b.BoxLeftover || b.Files != 8 || r.EndedAt.IsZero() || b.Findings != 1 {
		t.Fatalf("%+v", b)
	}
	if b.Posture == nil || !b.Posture.Accepted || b.Posture.Network != "none" {
		t.Fatalf("the posture was not kept: %+v", b.Posture)
	}
	if len(b.Results) != 2 || b.Results[0].Status != string(secassess.BoxStatusFound) || b.Results[0].Findings != 1 {
		t.Fatalf("%+v", b.Results)
	}
	// secrets was planned and never ran: reported as not run, never as nothing found.
	if b.Results[1].Step != "secrets" || b.Results[1].Status != string(secassess.BoxStatusNotRun) {
		t.Fatalf("%+v", b.Results[1])
	}
	paths := secassess.ResultPaths(boxRunID)
	rep, err := ReadResult(e.root, paths.Report, 1<<20)
	if err != nil || !strings.Contains(string(rep), "python.eval-request-input") || strings.Contains(string(rep), "ghost.py") || strings.Contains(string(rep), "observer-canary") {
		t.Fatalf("%v\n%s", err, rep)
	}
	for _, want := range []string{"Fake Sandbox Co", "were not used", "Every box this run made was deleted"} {
		if !strings.Contains(string(rep), want) {
			t.Errorf("the report lacks %q:\n%s", want, rep)
		}
	}
	sarif, err := ReadResult(e.root, paths.SARIF, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	p, perr := secassess.PrepareSARIF(sarif, secassess.BoxAssessment, boxRunID)
	if perr != nil || p.Kept != 1 {
		t.Fatalf("%v %+v", perr, p)
	}
	if v := Describe(e.root, r); v.State != secassess.StateFindingsReady {
		t.Fatalf("state %s", v.State)
	}
}

// Findings are never capped: a scan with thousands of findings has every one in the
// run's report and its SARIF file, and the record counts them all.
func TestBoxJobKeepsEveryFindingOfALargeScan(t *testing.T) {
	const n = 3000
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		fs := make([]secassess.BoxFinding, 0, n+1)
		for i := 1; i <= n; i++ {
			fs = append(fs, secassess.BoxFinding{Path: "app.py", RuleID: "python.rule-" + strconv.Itoa(i), Level: "warning", Line: 1 + i%8})
		}
		fs = append(fs, boxCanaryRaw(t, in.Nonce))
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Findings: fs})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if r.Box.Findings != n || r.Box.Results[0].Findings != n || r.Box.Unwritable != 0 {
		t.Fatalf("%+v", r.Box)
	}
	paths := secassess.ResultPaths(boxRunID)
	rep, err := ReadResult(e.root, paths.Report, 64<<20)
	if err != nil || strings.Count(string(rep), "- `python.rule-") != n {
		t.Fatalf("%v: %d lines in the report", err, strings.Count(string(rep), "- `python.rule-"))
	}
	sarif, err := ReadResult(e.root, paths.SARIF, 64<<20)
	if err != nil || strings.Count(string(sarif), `"ruleId"`) != n {
		t.Fatalf("%v: %d results in the SARIF", err, strings.Count(string(sarif), `"ruleId"`))
	}
	// The checkpoint holds them all too.
	if got := ReadBoxRaw(e.runs.Side(), boxRunID); len(got) != 1 || len(got[0].Findings) != n+1 {
		t.Fatalf("checkpoint holds %d steps", len(got))
	}
}

func TestBoxJobNeverWritesNothingFoundForAScanThatCouldNotShowItsSamples(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		// Engine self-test ok, the daemon's sample missing: a tree that hid it.
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "opengrep"})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if s := r.Box.Results[0]; s.Status != string(secassess.BoxStatusUnknown) || s.Reason != "daemon_canary_missing" {
		t.Fatalf("%+v", s)
	}
	rep, _ := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if strings.Contains(string(rep), "no findings reported") {
		t.Fatalf("an unproven scan reads as nothing found:\n%s", rep)
	}
	if _, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).SARIF, 1<<20); err == nil {
		t.Fatal("a findings file was written for a run with no findings")
	}
}

func TestBoxJobStopCancelsAndStillWritesWhatItHas(t *testing.T) {
	started := make(chan struct{})
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSecrets, Ran: true, EngineOutcome: "clean", EngineCanary: true})
		h.Start(secassess.BoxSAST)
		close(started)
		<-ctx.Done()
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSecrets, secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	<-started
	if !e.runners.Stop(boxRunID) {
		t.Fatal("stop found no job")
	}
	r := waitEnded(t, e)
	if r.Box.StopWhy != secassess.StopCancelled || r.EndWhy != secassess.EndStopped || r.Box.Phase != string(secassess.RunnerEnded) {
		t.Fatalf("%+v", r.Box)
	}
	if r.Box.Results[0].Status != string(secassess.BoxStatusNoneReported) || r.Box.Results[1].Status != string(secassess.BoxStatusNotRun) || r.Box.Results[1].Reason != secassess.StopCancelled {
		t.Fatalf("%+v", r.Box.Results)
	}
	rep, _ := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if !strings.Contains(string(rep), "did not finish") {
		t.Errorf("a stopped run does not say so:\n%s", rep)
	}
}

func TestBoxJobDaemonStopIsInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		close(started)
		<-ctx.Done()
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(ctx, e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	<-started
	cancel()
	r := waitEnded(t, e)
	if r.Box.Phase != string(secassess.RunnerInterrupted) || r.Box.StopWhy != secassess.StopDaemonStopped {
		t.Fatalf("%+v", r.Box)
	}
	if v := Describe(e.root, r); v.State != secassess.StateInterrupted {
		t.Fatalf("state %s", v.State)
	}
}

// A job whose executor panics still ends: the run is finished as box_failed, the
// hosted ledger is asked to delete any box of the run, and the daemon survives.
func TestBoxJobSurvivesAPanicAndAsksForTheBoxesToBeCleaned(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		panic("boom")
	})
	var cleaned []string
	e.deps.Cleanup = func(ctx context.Context, id string) error { cleaned = append(cleaned, id); return nil }
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if r.Box.StopWhy != secassess.BoxStopBoxFailed || r.Box.Phase != string(secassess.RunnerEnded) || !r.Box.BoxesGone || len(cleaned) != 1 || cleaned[0] != boxRunID {
		t.Fatalf("%+v %v", r.Box, cleaned)
	}
	if r.Box.Results[0].Status != string(secassess.BoxStatusNotRun) || r.Box.Results[0].Reason != secassess.BoxStopBoxFailed {
		t.Fatalf("%+v", r.Box.Results)
	}
	// The slot is free again.
	if _, ok := e.runners.Active(); ok {
		t.Fatal("the slot was not released")
	}
}

// A box that cannot be confirmed deleted is said so in the record and the report.
func TestBoxJobSaysWhenABoxCouldNotBeConfirmedDeleted(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		return BoxExecOut{StopWhy: secassess.BoxStopBoxFailed, BoxLeftover: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if r.Box.BoxesGone || !r.Box.BoxLeftover {
		t.Fatalf("%+v", r.Box)
	}
	rep, _ := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if !strings.Contains(string(rep), "was not reported deleted by the sandbox") || strings.Contains(string(rep), "Every box this run made was deleted") {
		t.Fatalf("%s", rep)
	}
}

func TestBoxJobIsOneAtATimeWithTheLLMRedTeam(t *testing.T) {
	release := make(chan struct{})
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		<-release
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	l := e.launch(secassess.BoxSAST)
	l.RunID = "aaaaaaaaaaaaaaaa"
	if _, err := StartBox(context.Background(), l, e.deps); !errors.Is(err, ErrRunnerBusy) {
		t.Fatalf("a second job started: %v", err)
	}
	// The record shows the first as live for the shared liveness check.
	r, _ := e.runs.Get(boxRunID)
	if !e.deps.RunLive(r) {
		t.Fatal("the running box job is not live")
	}
	if id, ok := e.deps.LiveRun(); !ok || id != boxRunID {
		t.Fatalf("%q %v", id, ok)
	}
	close(release)
	waitEnded(t, e)
}

// The restart pass: a run whose owner died is cleaned up (its boxes deleted),
// marked interrupted, and reported from the checkpoint, never left running. A box
// that cannot be confirmed deleted is said so.
func TestRestartBoxFinishesARunFromTheCheckpoint(t *testing.T) {
	for _, c := range []struct {
		name        string
		cleanupErr  error
		gone, stuck bool
	}{
		{"deleted", nil, true, false},
		{"leftover", errors.New("node unreachable"), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newBoxEnv(t, nil)
			procs := &processes{tokens: map[int]string{100: "boot1:100"}}
			now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
			if _, err := PrepareRunDir(e.root, boxRunID); err != nil {
				t.Fatal(err)
			}
			run := Run{ID: boxRunID, Kind: string(secassess.BoxAssessment), ProjectRootHash: "h", ProjectName: "demo", ConfirmedAt: now, Box: &BoxRecord{
				Phase: string(secassess.RunnerRunning), Planned: []string{"sast", "secrets"}, Nonce: "0123456789abcdef", StartedAt: now,
				Owner: &RunnerOwner{PID: 100, Start: "boot1:100"},
			}}
			if _, err := e.runs.Record(run, now); err != nil {
				t.Fatal(err)
			}
			_ = e.runs.Side().PutBoxRaw(boxRunID, []secassess.BoxStepRaw{{Step: secassess.BoxSecrets, Ran: true, EngineOutcome: "findings", EngineCanary: true, Findings: []secassess.BoxFinding{{Path: "app.py", RuleID: "secret.aws", Level: "error", Line: 2}}}})
			var cleaned []string
			d := e.deps
			d.PID, d.StartToken = func() int { return 200 }, procs.token
			d.Cleanup = func(ctx context.Context, id string) error { cleaned = append(cleaned, id); return c.cleanupErr }
			// The owner is alive: the pass leaves the run alone.
			if n := RestartBox(context.Background(), d, func(Run) string { return e.root }, now); n != 0 || len(cleaned) != 0 {
				t.Fatalf("a live owner's run was taken: %d %v", n, cleaned)
			}
			procs.set(100, "")
			if n := RestartBox(context.Background(), d, func(Run) string { return e.root }, now); n != 1 {
				t.Fatalf("finished %d", n)
			}
			if len(cleaned) != 1 || cleaned[0] != boxRunID {
				t.Fatalf("boxes not cleaned: %v", cleaned)
			}
			r, _ := e.runs.Get(boxRunID)
			if r.Box.Phase != string(secassess.RunnerInterrupted) || r.Box.BoxesGone != c.gone || r.Box.BoxLeftover != c.stuck || r.Box.StopWhy != secassess.StopDaemonStopped {
				t.Fatalf("%+v", r.Box)
			}
			var sastStatus, secretsStatus string
			for _, s := range r.Box.Results {
				switch s.Step {
				case "sast":
					sastStatus = s.Status
				case "secrets":
					secretsStatus = s.Status
				}
			}
			if len(r.Box.Results) != 2 || sastStatus != string(secassess.BoxStatusNotRun) || secretsStatus != string(secassess.BoxStatusFound) {
				t.Fatalf("sast %s secrets %s", sastStatus, secretsStatus)
			}
			if again := RestartBox(context.Background(), d, func(Run) string { return e.root }, now); again != 0 {
				t.Fatalf("a finished run was taken again: %d", again)
			}
		})
	}
}

func TestBoxRecordIsBounded(t *testing.T) {
	long := strings.Repeat("x", 5000)
	b := capBox(&BoxRecord{
		Phase: long, Planned: make([]string, 40), Results: make([]BoxStepRec, 40), Row: long, Nonce: long, Provider: long,
		Posture: &secassess.BoxPostureRecord{Network: long, Reason: long, Hosts: make([]string, 80)},
	})
	if len(b.Phase) > maxField || len(b.Planned) != 16 || len(b.Results) != 16 || len(b.Row) > maxField || len(b.Provider) > maxField {
		t.Fatalf("%d %d %d", len(b.Phase), len(b.Planned), len(b.Results))
	}
	if len(b.Posture.Network) > 40 || len(b.Posture.Reason) > 400 || len(b.Posture.Hosts) != 32 {
		t.Fatalf("%+v", b.Posture)
	}
	if capBox(nil) != nil {
		t.Fatal("nil grew")
	}
}

func TestWriteBoxFilesReplacesAndRemoves(t *testing.T) {
	root := t.TempDir()
	if _, err := PrepareRunDir(root, boxRunID); err != nil {
		t.Fatal(err)
	}
	if err := WriteBoxFiles(root, boxRunID, []byte("one"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := WriteBoxFiles(root, boxRunID, []byte("two"), nil); err != nil {
		t.Fatal(err)
	}
	p := secassess.ResultPaths(boxRunID)
	if b, _ := ReadResult(root, p.Report, 100); string(b) != "two" {
		t.Fatalf("%q", b)
	}
	if _, err := ReadResult(root, p.SARIF, 100); err == nil {
		t.Fatal("a stale findings file survived a run with none")
	}
	if err := DeleteBoxFiles(root, boxRunID); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResult(root, p.Report, 100); err == nil {
		t.Fatal("the report survived delete")
	}
	// A project the folder of which is a link out cannot be written through.
	outside := t.TempDir()
	link := filepath.Join(root, "evil")
	if err := os.Symlink(outside, link); err == nil {
		if err := WriteBoxFiles(link, boxRunID, []byte("x"), nil); err == nil {
			if _, serr := os.Stat(filepath.Join(outside, p.Report)); serr == nil {
				t.Fatal("wrote through a link")
			}
		}
	}
}

// A folder inside the project is the run's root: it is in the record, reaches the
// executor, the places findings cite are checked against that folder, and the
// report says so.
func TestBoxJobUsesAFolderInsideTheProjectAsItsRoot(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		if in.Request.Subdir != "crates/app" || in.ProjectRoot == "" {
			t.Errorf("the executor was not told the folder: %+v", in)
		}
		h.Upload(1, 16, 0)
		h.Start(secassess.BoxSAST)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Version: "1.30.1", Findings: []secassess.BoxFinding{
			{Path: "main.py", RuleID: "python.eval-request-input", Level: "error", Line: 2, Message: "eval of request input"}, // in the folder
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 3},                                    // only at the project's root
			boxCanaryRaw(t, in.Nonce),
		}})
		return BoxExecOut{BoxesGone: true}
	})
	if err := os.MkdirAll(filepath.Join(e.root, "crates", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "crates", "app", "main.py"), []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := e.launch(secassess.BoxSAST)
	l.Request.Subdir = "crates/app"
	run, err := StartBox(context.Background(), l, e.deps)
	if err != nil {
		t.Fatal(err)
	}
	if run.Box.Subdir != "crates/app" {
		t.Fatalf("%+v", run.Box)
	}
	r := waitEnded(t, e)
	if len(r.Box.Results) != 1 || r.Box.Results[0].Findings != 1 {
		t.Fatalf("a finding that cites a place outside the folder was kept, or the one inside was dropped: %+v", r.Box.Results)
	}
	rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if err != nil || !strings.Contains(string(rep), "the folder `crates/app` inside the project as its root") || !strings.Contains(string(rep), "main.py") || strings.Contains(string(rep), "`app.py`") {
		t.Errorf("%v\n%s", err, rep)
	}
}

// A repository run has no project folder to check the places findings cite against:
// the fetched tree this machine holds (RefRoot) is the reference, and the job
// removes it when it is done.
func TestBoxJobChecksARepositoryRunAgainstTheFetchedTree(t *testing.T) {
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "app.py"), []byte("a\nb\nc\nd\ne\nf\ng\nh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		if in.Request.RepoURL != "https://github.com/acme/app" || in.Request.Commit != strings.Repeat("a", 40) {
			t.Errorf("the request did not reach the executor: %+v", in.Request)
		}
		h.Upload(1, 16, 0)
		h.Start(secassess.BoxSAST)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Version: "1.30.1", Findings: []secassess.BoxFinding{
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 3, Message: "eval of request input"},
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 99}, // a line the tree does not have
			{Path: "ghost.py", RuleID: "python.eval-request-input", Level: "error", Line: 1},
			boxCanaryRaw(t, in.Nonce),
		}})
		return BoxExecOut{BoxesGone: true, RefRoot: tree}
	})
	l := e.launch(secassess.BoxSAST)
	l.Request.RepoURL, l.Request.Commit = "https://github.com/acme/app", strings.Repeat("a", 40)
	if _, err := StartBox(context.Background(), l, e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if r.Box.Source != "repository" || r.Box.Repo != l.Request.RepoURL || r.Box.Commit != l.Request.Commit {
		t.Fatalf("%+v", r.Box)
	}
	if len(r.Box.Results) != 1 || r.Box.Results[0].Status != string(secassess.BoxStatusFound) || r.Box.Results[0].Findings != 1 {
		t.Fatalf("%+v", r.Box.Results)
	}
	rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if err != nil || strings.Contains(string(rep), "ghost.py") || !strings.Contains(string(rep), "https://github.com/acme/app") {
		t.Fatalf("%v\n%s", err, rep)
	}
	if _, err := os.Stat(tree); err == nil {
		t.Error("the fetched tree was left on this machine")
	}
}

// With no copy of the tree to check against, a repository run says so and keeps the
// findings it was handed unchecked, as a note. The project's own folder is never the
// reference of a repository run: its files are not the repository's.
func TestBoxJobSaysARepositoryRunWasNotCheckedWhenItHasNoTree(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Start(secassess.BoxSAST)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Findings: []secassess.BoxFinding{
			{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 3}, boxCanaryRaw(t, in.Nonce),
		}})
		return BoxExecOut{BoxesGone: true}
	})
	l := e.launch(secassess.BoxSAST)
	l.Request.RepoURL, l.Request.Commit = "https://github.com/acme/app", strings.Repeat("b", 40)
	if _, err := StartBox(context.Background(), l, e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	rep, _ := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if !strings.Contains(string(rep), "not checked against a local copy") {
		t.Fatalf("%v\n%s", r.Box.Results, rep)
	}
}

func TestBoxJobKeepsAModelReviewApartFromTheFindings(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		if in.Extra.ReviewProfile != "assess-review-nvidia" {
			t.Errorf("the plan's review profile did not reach the executor: %+v", in.Extra)
		}
		h.Start(secassess.BoxReview)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxReview, Ran: true, Review: &secassess.BoxReviewRaw{
			Provider: "nvidia", Host: "integrate.api.nvidia.com", Model: "nvidia/x", Summary: "eval of input", KeyIsPlaceholder: true,
			Seen:  []secassess.BoxReviewSeen{{Path: "app.py", Lines: 8}},
			Cost:  secassess.BoxReviewCost{Paid: true, PromptTokens: 700, CompletionTokens: 90},
			Bytes: 16,
			Comments: []secassess.BoxReviewComment{
				{Path: "app.py", Line: 3, Severity: "high", Text: "eval runs request data."},
				{Path: "ghost.py", Line: 1, Severity: "high", Text: "a file the model was never shown"},
			},
		}})
		return BoxExecOut{BoxesGone: true}
	})
	l := e.launch(secassess.BoxReview)
	l.Request.ReviewModel, l.Extra.ReviewProfile = "nvidia:nvidia/x", "assess-review-nvidia"
	run, err := StartBox(context.Background(), l, e.deps)
	if err != nil {
		t.Fatal(err)
	}
	if run.Box.ReviewModel != "nvidia:nvidia/x" {
		t.Fatalf("the record does not name the model: %+v", run.Box)
	}
	r := waitEnded(t, e)
	if len(r.Box.Results) != 1 {
		t.Fatalf("%+v", r.Box.Results)
	}
	s := r.Box.Results[0]
	if s.Status != string(secassess.BoxStatusReviewed) || s.Comments != 1 || s.Findings != 0 || s.Model != "nvidia/x" || s.Cost == nil || !s.Cost.Paid || s.Cost.PromptTokens != 700 {
		t.Fatalf("%+v", s)
	}
	paths := secassess.ResultPaths(boxRunID)
	rep, err := ReadResult(e.root, paths.Report, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Model-generated review (not a scanner result)", "`app.py:3` (high, the model's rating)", "1 model comments were dropped", "Paid: nvidia bills your key"} {
		if !strings.Contains(string(rep), want) {
			t.Errorf("the report lacks %q:\n%s", want, rep)
		}
	}
	if strings.Contains(string(rep), "ghost.py") {
		t.Errorf("a comment on a file the model was not shown is in the report:\n%s", rep)
	}
	// A model's comments are not findings: no SARIF is written for a review alone.
	if _, err := ReadResult(e.root, paths.SARIF, 1<<20); err == nil {
		t.Fatal("a findings file was written for a review")
	}
	// The record carries counts and words only, never a comment's text.
	data, _ := json.Marshal(r.Box)
	if strings.Contains(string(data), "eval runs request data") || strings.Contains(string(data), "eval of input") {
		t.Errorf("the record holds the model's words: %s", data)
	}
}

// The host's reason for refusing the request is kept in the run row and the report,
// with the key, a masked key and the placeholder replaced.
func TestBoxJobKeepsWhyTheHostRefusedInTheRowAndReportWithoutTheKey(t *testing.T) {
	const key = "nvapi-Zk3Jq9Lm0Pq2Rs4Tu6Vw8Xy1Za3Bc5Dd7Ee9Ff"
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Start(secassess.BoxReview)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxReview, Ran: true, EngineReason: "model_key_refused", Review: &secassess.BoxReviewRaw{
			Provider: "nvidia", Host: "integrate.api.nvidia.com", Model: "nvidia/x", KeyIsPlaceholder: true, HTTP: 403,
			Seen:        []secassess.BoxReviewSeen{{Path: "app.py", Lines: 8}},
			Cost:        secassess.BoxReviewCost{Paid: true},
			Placeholder: "fake-ph-",
			HostMessage: "Authorization failed for " + key + " (nvapi-Zk***...9Ff) fake-ph-0f1e2d3c4b5a6978",
		}})
		return BoxExecOut{BoxesGone: true}
	})
	l := e.launch(secassess.BoxReview)
	l.Request.ReviewModel, l.Extra.ReviewProfile = "nvidia:nvidia/x", "assess-review-nvidia"
	if _, err := StartBox(context.Background(), l, e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	s := r.Box.Results[0]
	if s.Status != string(secassess.BoxStatusUnknown) || s.Reason != "model_key_refused" || s.HostHTTP != 403 || !strings.Contains(s.HostMessage, "Authorization failed") {
		t.Fatalf("%+v", s)
	}
	rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rep), "The host answered HTTP 403 and said: Authorization failed") || !strings.Contains(string(rep), "the model's host refused the key") {
		t.Errorf("the report does not say why:\n%s", rep)
	}
	data, _ := json.Marshal(r.Box)
	for _, bad := range []string{key, "Zk3Jq9", "9Ff)", "fake-ph-", "0f1e2d3c"} {
		if strings.Contains(string(rep), bad) || strings.Contains(string(data), bad) {
			t.Errorf("%q is in the report or the run row", bad)
		}
	}
}

// A step that ran on this machine copied no file into a box, and the row still says
// how many files it read; the review's count is the files it was shown.
func TestBoxJobKeepsTheTrueFileCountOfStepsThatRanOnThisMachine(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Start(secassess.BoxSecrets)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSecrets, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "Observer detectors", Files: 2179})
		h.Start(secassess.BoxReview)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxReview, Ran: true, Review: &secassess.BoxReviewRaw{
			Provider: "nvidia", Host: "h", Model: "nvidia/x", Summary: "fine", KeyIsPlaceholder: true,
			Seen: []secassess.BoxReviewSeen{{Path: "app.py", Lines: 8}, {Path: "b.py", Lines: 1}}, Cost: secassess.BoxReviewCost{Paid: true},
		}})
		return BoxExecOut{BoxesGone: true}
	})
	l := e.launch(secassess.BoxSecrets, secassess.BoxReview)
	l.Request.ReviewModel, l.Extra.ReviewProfile = "nvidia:nvidia/x", "assess-review-nvidia"
	if _, err := StartBox(context.Background(), l, e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if r.Box.Files != 0 {
		t.Errorf("no file was copied into a box: %d", r.Box.Files)
	}
	var got []string
	for _, s := range r.Box.Results {
		got = append(got, s.Step+"="+strconv.Itoa(s.Files))
	}
	if strings.Join(got, ",") != "secrets=2179,review=2" {
		t.Errorf("rows: %v", got)
	}
}

// The readings of the run, fetch and review boxes are kept beside the scan box's, each
// naming its box, in the record and the report; the extra hosts the run reached are
// kept too.
func TestBoxJobKeepsTheReadingOfEveryBox(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		scan := boxAcceptedPosture()
		run := secassess.BoxPostureRecord{Box: "run", Network: "limited", Isolation: "hw_vm", Hosts: []string{"registry.npmjs.org"}, Accepted: true}
		h.Posture(scan)
		h.Posture(run)
		h.Start(secassess.BoxSecrets)
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSecrets, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "Observer detectors", Files: 3})
		return BoxExecOut{BoxesGone: true, Posture: &scan, More: []secassess.BoxPostureRecord{run}, ExtraHosts: secassess.BoxExtraHosts()[:2]}
	})
	l := e.launch(secassess.BoxSecrets)
	if _, err := StartBox(context.Background(), l, e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	b := r.Box
	if b.Posture == nil || len(b.More) != 1 || b.More[0].Box != "run" || len(b.ExtraHosts) != 2 || b.ExtraHosts[0] != "proxy.golang.org" {
		t.Fatalf("%+v", b)
	}
	rep, _ := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	for _, want := range []string{"run box", "proxy.golang.org"} {
		if !strings.Contains(string(rep), want) {
			t.Errorf("the report lacks %q:\n%s", want, rep)
		}
	}
}
