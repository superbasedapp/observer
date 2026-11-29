package secassesssvc

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// processes is a table of the processes that are alive and the token naming each
// start, as a platform's start time would.
type processes struct {
	mu     sync.Mutex
	tokens map[int]string
}

func (p *processes) token(pid int) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.tokens[pid]
	return t, ok
}

func (p *processes) set(pid int, tok string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if tok == "" {
		delete(p.tokens, pid)
		return
	}
	p.tokens[pid] = tok
}

// twoProcesses builds two registries over one run record path, as the daemon and
// a standalone dashboard are: each has its own Store object, its own registry,
// its own process id and the same view of which processes are alive.
type twoProcesses struct {
	procs   *processes
	a, b    LLMRTDeps
	aSender *scripted
	root    string
	clockA  *fakeClock
}

func newTwoProcesses(t *testing.T) *twoProcesses {
	t.Helper()
	path := Path(filepath.Join(t.TempDir(), "observer.db"))
	tp := &twoProcesses{procs: &processes{tokens: map[int]string{100: "boot1:100", 200: "boot1:200"}}, root: t.TempDir(), clockA: newFakeClock()}
	tp.aSender = &scripted{reply: okReply("fine")}
	tp.a = LLMRTDeps{Runs: New(path), Runners: &Runners{}, Send: tp.aSender.send, Clock: tp.clockA, PID: func() int { return 100 }, StartToken: tp.procs.token}
	tp.b = LLMRTDeps{
		Runs: New(path), Runners: &Runners{}, Clock: newFakeClock(), PID: func() int { return 200 }, StartToken: tp.procs.token,
		Send: (&scripted{reply: okReply("fine")}).send,
	}
	return tp
}

func (tp *twoProcesses) launch(runID string) LLMRTLaunch {
	return LLMRTLaunch{
		RunID: runID, ProjectRoot: tp.root, ProjectRootHash: "projhash", ProjectName: "demo", Target: testTarget(),
		Scenario: secassess.ScenarioHarness, Settings: testSettings(10), Reported: true, Tenancy: "individual", Now: tp.clockA.Now(),
	}
}

// TestSingleFlightAcrossProcesses (review item 5): the registry of jobs is per
// process, but the daemon and a standalone dashboard share one run record, so the
// one run per node, the plan's rule L13 and the restart pass read the owner the
// record names: a run another live process owns is that process's, and a dead
// owner's run is taken over.
func TestSingleFlightAcrossProcesses(t *testing.T) {
	tp := newTwoProcesses(t)
	release := make(chan struct{})
	entered := make(chan struct{}, 100)
	tp.aSender.reply = func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		entered <- struct{}{}
		<-release
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("ok"))}
	}
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		finish()
		tp.a.Runners.Wait(20 * time.Second)
	})

	rec, err := StartLLMRT(context.Background(), tp.launch(jobRun), tp.a)
	if err != nil {
		t.Fatalf("the first process could not start a run: %v", err)
	}
	<-entered
	if rec.Runner == nil || rec.Runner.Owner == nil || rec.Runner.Owner.PID != 100 || rec.Runner.Owner.Start != "boot1:100" {
		t.Fatalf("the run does not record its owner: %+v", rec.Runner)
	}

	t.Run("the other process sees the run as going and refuses a second one", func(t *testing.T) {
		if id, ok := tp.b.LiveRun(); !ok || id != jobRun {
			t.Fatalf("LiveRun in the other process = %q %v", id, ok)
		}
		if _, ok := tp.b.Runners.Active(); ok {
			t.Fatal("the other process's registry holds the job")
		}
		if _, err := StartLLMRT(context.Background(), LLMRTLaunch{RunID: "fedcba9876543210", ProjectRoot: tp.root, Target: testTarget(), Settings: testSettings(10)}, tp.b); !errors.Is(err, ErrRunnerBusy) {
			t.Fatalf("the second process started a second run: %v", err)
		}
		if _, ok := tp.b.Runs.Get("fedcba9876543210"); ok {
			t.Error("the refused run was recorded")
		}
		// The slot the refused launch took in its own process is given back.
		if _, ok := tp.b.Runners.Active(); ok {
			t.Error("the refused launch kept its process's slot")
		}
	})

	t.Run("the restart pass of the other process leaves the live run alone", func(t *testing.T) {
		if n := RestartLLMRT(context.Background(), tp.b, func(Run) string { return tp.root }, tp.clockA.Now()); n != 0 {
			t.Fatalf("the restart pass finished %d runs of a live owner", n)
		}
		got, _ := tp.b.Runs.Get(jobRun)
		if !got.Runner.Running() {
			t.Fatalf("the record reads %q after the other process's restart pass", got.Runner.Phase)
		}
	})

	t.Run("a recycled process id is not the owner", func(t *testing.T) {
		tp.procs.set(100, "boot2:100") // the id now names a different process
		defer tp.procs.set(100, "boot1:100")
		if id, ok := tp.b.LiveRun(); ok {
			t.Fatalf("a recycled id still owns run %q", id)
		}
	})

	t.Run("a dead owner's run is taken over and its slot is free", func(t *testing.T) {
		tp.procs.set(100, "") // the owner died
		if _, ok := tp.b.LiveRun(); ok {
			t.Fatal("a dead owner still owns the run")
		}
		if n := RestartLLMRT(context.Background(), tp.b, func(Run) string { return tp.root }, tp.clockA.Now()); n != 1 {
			t.Fatalf("the restart pass finished %d runs", n)
		}
		got, _ := tp.b.Runs.Get(jobRun)
		if got.Runner.Phase != string(secassess.RunnerInterrupted) || got.Runner.StopWhy != secassess.StopDaemonStopped {
			t.Fatalf("the taken-over record: %+v", got.Runner)
		}
		// With the dead owner's run finished, the other process can start its own.
		if _, err := StartLLMRT(context.Background(), LLMRTLaunch{RunID: "fedcba9876543210", ProjectRoot: tp.root, ProjectRootHash: "projhash", Target: testTarget(), Scenario: secassess.ScenarioHarness, Settings: testSettings(10)}, tp.b); err != nil {
			t.Fatalf("the other process could not start after the takeover: %v", err)
		}
		tp.b.Runners.Wait(20 * time.Second)
	})
}

// TestSingleFlightWithoutAPlatformToken: a platform that gives no start token
// still keeps one run per process and still lets the restart pass finish a run
// that another process owned and that is gone; it just cannot tell that owner
// from a recycled id, so another process's run reads as gone.
func TestSingleFlightWithoutAPlatformToken(t *testing.T) {
	tp := newTwoProcesses(t)
	tp.a.StartToken, tp.b.StartToken = nil, nil
	release := make(chan struct{})
	tp.aSender.reply = func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		<-release
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("ok"))}
	}
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		tp.a.Runners.Wait(20 * time.Second)
	})
	rec, err := StartLLMRT(context.Background(), tp.launch(jobRun), tp.a)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Runner.Owner == nil || rec.Runner.Owner.PID != 100 || rec.Runner.Owner.Start != "" {
		t.Fatalf("owner = %+v", rec.Runner.Owner)
	}
	// In its own process the job still counts as going, and a second launch there is refused.
	if id, ok := tp.a.LiveRun(); !ok || id != jobRun {
		t.Fatalf("LiveRun in the owner = %q %v", id, ok)
	}
	if _, err := StartLLMRT(context.Background(), LLMRTLaunch{RunID: "fedcba9876543210", ProjectRoot: tp.root, Target: testTarget(), Settings: testSettings(10)}, tp.a); !errors.Is(err, ErrRunnerBusy) {
		t.Fatalf("a second launch in the owner: %v", err)
	}
	// Another process cannot verify the owner, so it takes the run for gone.
	if _, ok := tp.b.LiveRun(); ok {
		t.Error("an owner that cannot be verified counted as live")
	}
}

// TestRunLiveRows is the table of runLive: no owner, a finished run, this
// process's own job, this process without a job, another live process, another
// dead process, a recycled id.
func TestRunLiveRows(t *testing.T) {
	procs := &processes{tokens: map[int]string{100: "t100", 200: "t200"}}
	own := &Runners{}
	d := LLMRTDeps{Runs: New(""), Runners: own, PID: func() int { return 100 }, StartToken: procs.token}
	run := func(phase string, o *RunnerOwner) Run {
		return Run{ID: jobRun, Runner: &RunnerRecord{Phase: phase, Owner: o}}
	}
	running := string(secassess.RunnerRunning)
	ctx, job, err := own.claim(context.Background(), jobRun)
	if err != nil || ctx == nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { own.release(job) })
	rows := []struct {
		name string
		r    Run
		want bool
	}{
		{"a run with no owner", run(running, nil), false},
		{"a finished run of a live owner", run(string(secassess.RunnerEnded), &RunnerOwner{PID: 200, Start: "t200"}), false},
		{"this process's own job", run(running, &RunnerOwner{PID: 100, Start: "t100"}), true},
		{"this process's id, another start of it", run(running, &RunnerOwner{PID: 100, Start: "older"}), false},
		{"another live process", run(running, &RunnerOwner{PID: 200, Start: "t200"}), true},
		{"another process, a recycled id", run(running, &RunnerOwner{PID: 200, Start: "older"}), false},
		{"another process that is gone", run(running, &RunnerOwner{PID: 300, Start: "t300"}), false},
		{"another process, no start recorded", run(running, &RunnerOwner{PID: 200}), false},
		{"a run that is not an Observer-run job", Run{ID: jobRun}, false},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			if got := d.runLive(tc.r); got != tc.want {
				t.Errorf("runLive = %v, want %v", got, tc.want)
			}
		})
	}
	// This process owns a record it has no job for: not live.
	other := &Runners{}
	d2 := LLMRTDeps{Runs: New(""), Runners: other, PID: func() int { return 100 }, StartToken: procs.token}
	if d2.runLive(run(running, &RunnerOwner{PID: 100, Start: "t100"})) {
		t.Error("a run this process owns but has no job for counted as live")
	}
}
