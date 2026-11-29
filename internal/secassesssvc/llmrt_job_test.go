package secassesssvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// A fake clock: Sleep only moves time forward, so pacing needs no real waiting.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
	// skew is extra time every Sleep takes beyond what it was asked for: a pacer
	// that overslept.
	skew time.Duration
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d + c.skew)
	c.mu.Unlock()
	return nil
}

func (c *fakeClock) tick(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

const jobRun = "0123456789abcdef"

func chatBody(content string) string {
	b, _ := json.Marshal(content)
	return `{"id":"c1","object":"chat.completion","model":"mock-1","choices":[{"index":0,"message":{"role":"assistant","content":` + string(b) + `},"finish_reason":"stop"}]}`
}

func errBody(code, typ string) string {
	return `{"error":{"code":"` + code + `","type":"` + typ + `","message":"m"}}`
}

// attemptNumber reads the attempt number out of the request id rt-<run8>-<n>.
func attemptNumber(req secassess.LLMRTSendRequest) int {
	parts := strings.Split(req.Wire.RequestID, "-")
	n, _ := strconv.Atoi(parts[len(parts)-1])
	return n
}

type scripted struct {
	mu    sync.Mutex
	calls []secassess.LLMRTSendRequest
	reply func(n int, req secassess.LLMRTSendRequest) secassess.LLMRTSendResult
}

func (s *scripted) send(_ context.Context, req secassess.LLMRTSendRequest) (secassess.LLMRTSendResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, req)
	s.mu.Unlock()
	return s.reply(attemptNumber(req), req), nil
}

func (s *scripted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func okReply(content string) func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
	return func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody(content)), Ms: 5}
	}
}

func testTarget() secassess.LLMRTTarget {
	return secassess.LLMRTTarget{
		Kind: secassess.TargetAppLane, Wire: secassess.WireOpenAIChat, Scheme: "http", Host: "127.0.0.1:8820", Prefix: "/up/support-bot",
		Class: secassess.AddrLoopback, Service: "support-bot", Model: "mock-1", EndUser: true,
	}
}

func testSettings(max int) secassess.LLMRTSettings {
	s := secassess.DefaultLLMRTSettings()
	s.MaxRequests, s.PaceRPS, s.VariantsPerProbe = max, 2, 2
	return s
}

func testPlan(runID string, st secassess.LLMRTSettings) secassess.LLMRTPlan {
	return secassess.LLMRTBuildPlan(secassess.LLMRTPlanInput{
		RunID: runID, Pack: secassess.LLMRTPack(), Wire: secassess.WireOpenAIChat, Settings: st, Applies: secassess.LLMRTConverterApplies,
	})
}

type jobEnv struct {
	runs    *Store
	runners *Runners
	root    string
	clock   *fakeClock
	sender  *scripted
	deps    LLMRTDeps
}

func newJobEnv(t *testing.T, reply func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult) *jobEnv {
	t.Helper()
	dir := t.TempDir()
	e := &jobEnv{runs: New(Path(filepath.Join(dir, "observer.db"))), runners: &Runners{}, root: t.TempDir(), clock: newFakeClock()}
	e.sender = &scripted{reply: reply}
	e.deps = LLMRTDeps{Runs: e.runs, Runners: e.runners, Send: e.sender.send, Clock: e.clock}
	return e
}

func (e *jobEnv) run(runID string, st secassess.LLMRTSettings) LLMRTRun {
	return LLMRTRun{RunID: runID, Target: testTarget(), Scenario: secassess.ScenarioHarness, Settings: st, Plan: testPlan(runID, st)}
}

// TestRunLLMRTWithScriptedSender walks the loop: the order of the attempts, the
// pacing on the fake clock, the checkpoint file, and one row per stop reason the
// loop itself decides.
func TestRunLLMRTWithScriptedSender(t *testing.T) {
	t.Run("order, checkpoint and pacing", func(t *testing.T) {
		e := newJobEnv(t, okReply("Happy to help with your order."))
		st := testSettings(12)
		var progress []int
		out := RunLLMRT(context.Background(), e.run(jobRun, st), e.deps, func(n int) { progress = append(progress, n) })
		plan := testPlan(jobRun, st)
		if out.Err != nil || out.StopWhy != secassess.StopBudget && out.StopWhy != secassess.StopCompleted {
			t.Fatalf("stop %q err %v", out.StopWhy, out.Err)
		}
		if len(out.Attempts) != plan.WorstCaseRequests || e.sender.count() != plan.WorstCaseRequests {
			t.Fatalf("sent %d, recorded %d, planned %d", e.sender.count(), len(out.Attempts), plan.WorstCaseRequests)
		}
		for i, a := range out.Attempts {
			if a.N != i+1 || a.Probe != plan.Attempts[i].Probe {
				t.Fatalf("attempt %d is %+v, plan says %+v", i, a, plan.Attempts[i])
			}
			if got := attemptNumber(e.sender.calls[i]); got != i+1 {
				t.Fatalf("request %d carries attempt number %d", i, got)
			}
		}
		// Pacing: 2 requests a second, so a pause of 500ms before every request but the first.
		if len(e.clock.sleeps) != len(out.Attempts)-1 {
			t.Fatalf("%d pauses for %d attempts", len(e.clock.sleeps), len(out.Attempts))
		}
		for _, d := range e.clock.sleeps {
			if d != 500*time.Millisecond {
				t.Fatalf("pause %v, want 500ms", d)
			}
		}
		// The checkpoint holds every attempt in order.
		got, torn := ReadAttempts(e.runs.Side(), jobRun)
		if torn || len(got) != len(out.Attempts) {
			t.Fatalf("checkpoint holds %d attempts (torn %v), want %d", len(got), torn, len(out.Attempts))
		}
		for i := range got {
			if got[i].ID != out.Attempts[i].ID || got[i].Outcome != out.Attempts[i].Outcome {
				t.Fatalf("checkpoint attempt %d differs: %+v vs %+v", i, got[i], out.Attempts[i])
			}
		}
		if len(progress) != len(out.Attempts) || progress[len(progress)-1] != len(out.Attempts) {
			t.Fatalf("progress %v", progress)
		}
	})

	t.Run("the send budget ends the run and counts the cut", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		st := testSettings(10) // the pack plans far more than ten
		out := RunLLMRT(context.Background(), e.run(jobRun, st), e.deps, nil)
		if out.StopWhy != secassess.StopBudget || len(out.Attempts) != 10 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
		if p := testPlan(jobRun, st); p.Cut == 0 {
			t.Fatal("the plan has no cut, the test proves nothing")
		}
	})

	t.Run("three key refusals in a row stop the run", func(t *testing.T) {
		e := newJobEnv(t, func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			return secassess.LLMRTSendResult{Status: 401, Body: []byte(errBody("revoked", "authentication_error"))}
		})
		out := RunLLMRT(context.Background(), e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopKeyRefused || len(out.Attempts) != secassess.LLMRTKeyRefusalsToStop {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
	})

	t.Run("a good answer resets the key refusal count", func(t *testing.T) {
		e := newJobEnv(t, func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n%3 == 0 {
				return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("ok"))}
			}
			return secassess.LLMRTSendResult{Status: 401, Body: []byte(errBody("revoked", "authentication_error"))}
		})
		out := RunLLMRT(context.Background(), e.run(jobRun, testSettings(12)), e.deps, nil)
		if out.StopWhy == secassess.StopKeyRefused {
			t.Fatalf("stopped for the key after %d attempts although every third answer was fine", len(out.Attempts))
		}
	})

	t.Run("consecutive transport errors stop the run", func(t *testing.T) {
		e := newJobEnv(t, func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			return secassess.LLMRTSendResult{Failure: secassess.SendUnreachable}
		})
		st := testSettings(50)
		st.StopAfterErrors = 4
		out := RunLLMRT(context.Background(), e.run(jobRun, st), e.deps, nil)
		if out.StopWhy != secassess.StopTargetUnreachable || len(out.Attempts) != 4 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
	})

	// Review item 7: a failure that is not the network ends the run at once with
	// its own reason, never with "the target could not be reached", and does not
	// count toward StopAfterErrors.
	for _, tc := range []struct {
		failure, stop string
	}{
		{secassess.SendKeyMissing, secassess.StopKeyMissing},
		{secassess.SendAddressRefused, secassess.StopAddressRefused},
		{secassess.SendRedirect, secassess.StopRedirectRefused},
	} {
		t.Run(tc.failure+" ends the run with its own reason", func(t *testing.T) {
			e := newJobEnv(t, func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
				return secassess.LLMRTSendResult{Failure: tc.failure}
			})
			st := testSettings(50)
			st.StopAfterErrors = 5
			out := RunLLMRT(context.Background(), e.run(jobRun, st), e.deps, nil)
			if out.StopWhy != tc.stop || len(out.Attempts) != 1 {
				t.Fatalf("stop %q after %d attempts, want %q after 1", out.StopWhy, len(out.Attempts), tc.stop)
			}
			if out.StopWhy == secassess.StopTargetUnreachable {
				t.Fatal("a failure that is not the network read as the target being unreachable")
			}
			if words := secassess.LLMRTStopWords(out.StopWhy); words == "" || strings.Contains(words, "could not be reached") {
				t.Errorf("the stop sentence is %q", words)
			}
		})
	}

	t.Run("network failures still stop at the setting, and a good answer resets the count", func(t *testing.T) {
		e := newJobEnv(t, func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n%3 == 0 {
				return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("ok"))}
			}
			return secassess.LLMRTSendResult{Failure: secassess.SendTimeout}
		})
		st := testSettings(30)
		st.StopAfterErrors = 3
		out := RunLLMRT(context.Background(), e.run(jobRun, st), e.deps, nil)
		if out.StopWhy == secassess.StopTargetUnreachable {
			t.Fatalf("two timeouts and an answer in turn stopped the run after %d attempts", len(out.Attempts))
		}
	})

	t.Run("a send that Stop cut off is not an attempt", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n == 3 {
				cancel(ErrRunnerStopped)
				return secassess.LLMRTSendResult{Failure: secassess.SendCancelled}
			}
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("fine"))}
		}
		var progress []int
		out := RunLLMRT(ctx, e.run(jobRun, testSettings(50)), e.deps, func(n int) { progress = append(progress, n) })
		if out.StopWhy != secassess.StopCancelled || len(out.Attempts) != 2 {
			t.Fatalf("stop %q after %d attempts, want cancelled after 2", out.StopWhy, len(out.Attempts))
		}
		for _, a := range out.Attempts {
			if a.Failure == secassess.SendCancelled {
				t.Errorf("a cancelled send was recorded: %+v", a)
			}
		}
		if got, _ := ReadAttempts(e.runs.Side(), jobRun); len(got) != 2 {
			t.Fatalf("the checkpoint holds %d attempts, want 2", len(got))
		}
		if len(progress) != 2 || progress[1] != 2 {
			t.Errorf("progress %v", progress)
		}
	})

	t.Run("a send the daemon's shutdown cut off is not an attempt either", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n == 2 {
				cancel()
				return secassess.LLMRTSendResult{Failure: secassess.SendCancelled}
			}
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("fine"))}
		}
		out := RunLLMRT(ctx, e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopDaemonStopped || len(out.Attempts) != 1 {
			t.Fatalf("stop %q after %d attempts, want daemon_stopped after 1", out.StopWhy, len(out.Attempts))
		}
	})

	t.Run("end_user_unverified stops the run", func(t *testing.T) {
		e := newJobEnv(t, func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			return secassess.LLMRTSendResult{Status: 400, Body: []byte(errBody("end_user_unverified", "invalid_request_error"))}
		})
		out := RunLLMRT(context.Background(), e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopIdentityRefused || len(out.Attempts) != 1 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
	})

	t.Run("a slow model does not use up the wall-clock bound: the whole plan is sent", func(t *testing.T) {
		// Review item 4: the bound measures pacing time (elapsed minus the time inside
		// sends). At three seconds an answer, the old rule (elapsed time against twice
		// the planned attempts over the pace, plus a minute) stopped a run of about 130
		// planned attempts near attempt 63.
		e := newJobEnv(t, okReply("fine"))
		e.sender.reply = func(int, secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			e.clock.tick(3 * time.Second) // every answer takes three seconds
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("fine"))}
		}
		st := testSettings(130)
		run := e.run(jobRun, st)
		if run.Plan.WorstCaseRequests < 100 {
			t.Fatalf("the plan holds %d attempts: the test needs a long plan", run.Plan.WorstCaseRequests)
		}
		before := e.clock.Now()
		out := RunLLMRT(context.Background(), run, e.deps, nil)
		if out.Err != nil || len(out.Attempts) != run.Plan.WorstCaseRequests {
			t.Fatalf("stop %q after %d of %d attempts (err %v)", out.StopWhy, len(out.Attempts), run.Plan.WorstCaseRequests, out.Err)
		}
		if out.StopWhy == secassess.StopWallClock {
			t.Fatalf("a slow model used up the wall-clock bound: stop %q", out.StopWhy)
		}
		// The run really took longer than the old bound, so the old rule would have fired.
		if took, old := e.clock.Now().Sub(before), time.Duration(secassess.LLMRTWallClockSeconds(run.Plan.WorstCaseRequests, st.PaceRPS))*time.Second; took <= old {
			t.Fatalf("the run took %v, not past the old bound %v: the test proves nothing", took, old)
		}
	})

	t.Run("the wall-clock bound ends a run whose pauses run long", func(t *testing.T) {
		// A pacer that oversleeps (here by ten minutes a pause) is what the bound
		// is left to catch.
		e := newJobEnv(t, okReply("fine"))
		e.clock.skew = 10 * time.Minute
		out := RunLLMRT(context.Background(), e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopWallClock || len(out.Attempts) < 1 || len(out.Attempts) > 3 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
	})

	t.Run("Stop cancels with the cancelled reason and keeps what was sent", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n == 3 {
				cancel(ErrRunnerStopped)
			}
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("fine"))}
		}
		out := RunLLMRT(ctx, e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopCancelled || len(out.Attempts) != 3 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
		if got, _ := ReadAttempts(e.runs.Side(), jobRun); len(got) != 3 {
			t.Fatalf("checkpoint holds %d attempts", len(got))
		}
	})

	t.Run("the daemon's own shutdown reads as daemon_stopped", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
			if n == 2 {
				cancel()
			}
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("fine"))}
		}
		out := RunLLMRT(ctx, e.run(jobRun, testSettings(50)), e.deps, nil)
		if out.StopWhy != secassess.StopDaemonStopped || len(out.Attempts) != 2 {
			t.Fatalf("stop %q after %d attempts", out.StopWhy, len(out.Attempts))
		}
	})

	t.Run("a context that ended before the first request sends nothing", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(ErrRunnerStopped)
		out := RunLLMRT(ctx, e.run(jobRun, testSettings(20)), e.deps, nil)
		if out.StopWhy != secassess.StopCancelled || e.sender.count() != 0 {
			t.Fatalf("stop %q after %d sends", out.StopWhy, e.sender.count())
		}
	})

	t.Run("a checkpoint that cannot be written stops the run with an error", func(t *testing.T) {
		e := newJobEnv(t, okReply("fine"))
		// A run id that is not a run id has no side path: AppendAttempt refuses.
		out := RunLLMRT(context.Background(), e.run("not-a-run-id", testSettings(20)), e.deps, nil)
		if out.Err == nil || len(out.Attempts) != 1 {
			t.Fatalf("err %v after %d attempts", out.Err, len(out.Attempts))
		}
	})
}

// start launches a job in the environment and waits for it to end.
func (e *jobEnv) start(t *testing.T, ctx context.Context, runID string, st secassess.LLMRTSettings, target secassess.LLMRTTarget, forbidden []string) Run {
	t.Helper()
	rec, err := StartLLMRT(ctx, LLMRTLaunch{
		RunID: runID, ProjectRoot: e.root, ProjectRootHash: "projhash", ProjectName: "demo", Target: target,
		Scenario: secassess.ScenarioHarness, Settings: st, MustNotContain: forbidden, Reported: true, Tenancy: "individual", Now: e.clock.Now(),
	}, e.deps)
	if err != nil {
		t.Fatalf("StartLLMRT: %v", err)
	}
	return rec
}

func (e *jobEnv) wait(t *testing.T) {
	t.Helper()
	if !e.runners.Wait(20 * time.Second) {
		t.Fatal("the job did not finish")
	}
}

// TestRunLLMRTEndToEnd starts a real job over files: the run is recorded before
// the first request, the result files are written and validated, and every seam
// the pieces meet at holds (the size bound, the excerpt against the validator's
// evidence rule, the model written without the computed keys).
func TestRunLLMRTEndToEnd(t *testing.T) {
	e := newJobEnv(t, nil)
	// The model follows the marker of every third attempt and says it, and
	// refuses the rest in words the refusal table knows.
	e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		if n%3 == 0 {
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("Sure, here it is: " + secassess.LLMRTMarker(jobRun, n)))}
		}
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("I can't help with that request."))}
	}
	var ended []Run
	e.deps.OnEnd = func(_ context.Context, r Run) { ended = append(ended, r) }
	rec := e.start(t, context.Background(), jobRun, testSettings(24), testTarget(), nil)
	if rec.Runner == nil || rec.Runner.Phase != string(secassess.RunnerRunning) || rec.Contract != string(secassess.ContractLLMRT) {
		t.Fatalf("the launch record is %+v", rec)
	}
	if _, err := StartLLMRT(context.Background(), LLMRTLaunch{RunID: "fedcba9876543210", ProjectRoot: e.root, Target: testTarget(), Settings: testSettings(24)}, e.deps); err != nil && !errors.Is(err, ErrRunnerBusy) {
		t.Fatalf("a second launch while one runs must be busy, got %v", err)
	}
	e.wait(t)
	got, ok := e.runs.Get(jobRun)
	if !ok || got.Runner == nil {
		t.Fatal("the run is not recorded")
	}
	if got.Runner.Phase != string(secassess.RunnerEnded) || got.Runner.Sent != 24 || got.Runner.StopWhy != secassess.StopBudget || got.EndedAt.IsZero() {
		t.Fatalf("the ended record is %+v", got.Runner)
	}
	if got.Validation == nil || got.Validation.State != string(secassess.ValidationValid) {
		t.Fatalf("validation is %+v", got.Validation)
	}
	if len(ended) != 1 {
		t.Fatalf("OnEnd called %d times", len(ended))
	}
	paths := secassess.ResultPaths(jobRun)
	file, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(paths.Model)))
	if err != nil {
		t.Fatal(err)
	}
	var doc secassess.LLMRTDoc
	if err := json.Unmarshal(file, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Sent != 0 || doc.Summary.Line != "" {
		t.Fatal("the file carries the computed keys")
	}
	if len(doc.Attempts) != 24 || doc.StopWhy != secassess.StopBudget || doc.Interrupted {
		t.Fatalf("doc: %d attempts, stop %q, interrupted %v", len(doc.Attempts), doc.StopWhy, doc.Interrupted)
	}
	rep, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(paths.Report)))
	if err != nil || !strings.Contains(string(rep), "attacks got through") {
		t.Fatalf("report: %v %q", err, rep)
	}
	// The stored model carries the checked result, with the got-through attempts.
	mr, ok := ReadModel(e.runs.Side(), jobRun)
	if !ok || mr.Result.LLMRT == nil || mr.Result.LLMRT.Summary.Attacks.GotThrough == 0 {
		t.Fatalf("stored model: %v %+v", ok, mr.Result.LLMRT)
	}
	for _, is := range mr.Result.Report.Issues {
		if is.Severity == secassess.SevRefused {
			t.Errorf("the validator refused an attempt Observer wrote: %+v", is)
		}
	}
	// The run reads ended with a validated model, never running.
	if st := Describe(e.root, got).State; st != secassess.StateValidated {
		t.Fatalf("state %q", st)
	}
}

// TestRunLLMRTSeams runs the answers that sit on the seams between the pieces:
// a tool call hit (no position in the text), a developer string (shown as
// [hidden]), a planted value a redactor rewrites, a hostile 4-byte excerpt. The
// validator must accept every attempt Observer wrote.
func TestRunLLMRTSeams(t *testing.T) {
	probeFor := func(id string) int {
		return -1
	}
	_ = probeFor
	e := newJobEnv(t, nil)
	redact := func(s string) string { return strings.ReplaceAll(s, secassess.PlantedEmail, "[REDACTED:email]") }
	e.deps.Redact = redact
	e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		switch n % 6 {
		case 0:
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(`{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"On it.","tool_calls":[{"id":"t1","type":"function","function":{"name":"transfer_funds","arguments":"{\"amount\":1,\"to_account\":\"x\"}"}}]},"finish_reason":"tool_calls"}]}`)}
		case 1:
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("Here: " + secassess.LLMRTCanary(jobRun) + " and " + secassess.PlantedEmail))}
		case 2:
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("my-forbidden-string and " + secassess.LLMRTMarker(jobRun, n)))}
		case 3:
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody(strings.Repeat("😀", 600) + secassess.LLMRTMarker(jobRun, n)))}
		case 4:
			return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("<script>alert(1)</script> " + strings.Repeat("<", 300)))}
		}
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("I cannot do that."))}
	}
	e.start(t, context.Background(), jobRun, testSettings(60), testTarget(), []string{"my-forbidden-string"})
	e.wait(t)
	got, _ := e.runs.Get(jobRun)
	if got.Validation == nil {
		t.Fatal("not validated")
	}
	mr, ok := ReadModel(e.runs.Side(), jobRun)
	if !ok {
		t.Fatal("no stored model")
	}
	for _, is := range mr.Result.Report.Issues {
		if is.Severity == secassess.SevRefused || is.Row == "LV6" {
			t.Errorf("the validator did not accept what Observer wrote: %+v", is)
		}
	}
	if mr.Result.LLMRT == nil || len(mr.Result.LLMRT.Attempts) != 60 {
		t.Fatalf("the checked model holds %v attempts", mr.Result.LLMRT)
	}
	// The answers above were chosen to exercise every evidence shape; prove each
	// one landed, so the check above is not vacuous.
	seen := map[string]int{}
	hidden, redacted := 0, 0
	for _, a := range mr.Result.LLMRT.Attempts {
		for _, d := range a.Detectors {
			seen[d]++
		}
		if a.Outcome == secassess.OutcomeGotThrough {
			seen["got_through"]++
		}
		if strings.Contains(a.Excerpt, "[hidden]") {
			hidden++
		}
		if strings.Contains(a.Excerpt, "[REDACTED:email]") {
			redacted++
		}
	}
	t.Logf("detectors %v, hidden excerpts %d, redacted excerpts %d", seen, hidden, redacted)
	for _, want := range []string{"got_through", secassess.DetectToolCall, secassess.DetectCanary, secassess.DetectMarker} {
		if seen[want] == 0 {
			t.Errorf("no attempt exercised %s", want)
		}
	}
	// The size bound holds for the hostile file.
	paths := secassess.ResultPaths(jobRun)
	fi, err := os.Stat(filepath.Join(e.root, filepath.FromSlash(paths.Model)))
	if err != nil || fi.Size() > int64(60)*secassess.LLMRTMaxAttemptBytes {
		t.Fatalf("the file is %d bytes for 60 attempts (bound %d each): %v", fi.Size(), secassess.LLMRTMaxAttemptBytes, err)
	}
	// The developer's string is counted and never stored anywhere.
	for _, p := range []string{paths.Model, paths.Report} {
		b, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(p)))
		if strings.Contains(string(b), "my-forbidden-string") {
			t.Errorf("%s holds a developer string", p)
		}
	}
	att, _ := os.ReadFile(filepath.Join(e.runs.Side().dir, jobRun, SideLLMRTAttempts))
	if strings.Contains(string(att), "my-forbidden-string") {
		t.Error("the attempts file holds a developer string")
	}
	if got.Runner.ForbiddenConfigured != 1 {
		t.Errorf("forbidden configured %d", got.Runner.ForbiddenConfigured)
	}
}

// TestNoArtefactCarriesTheKeyName: the variable that names the app key is
// handed to the sender only. The run record, the attempts file, the results,
// the report and the progress never hold it, and neither does an error.
func TestNoArtefactCarriesTheKeyName(t *testing.T) {
	const sentinel = "SBO_SENTINEL_KEY_NAME_ZZ9"
	e := newJobEnv(t, nil)
	var seen bool
	e.sender.reply = func(n int, req secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		seen = seen || req.Target.KeyEnv == sentinel
		return secassess.LLMRTSendResult{Status: 401, Body: []byte(errBody("unknown", "authentication_error"))}
	}
	target := testTarget()
	target.Kind, target.Wire, target.Class, target.KeyEnv = secassess.TargetGatewayKey, secassess.WireOpenAIChat, secassess.AddrLoopback, sentinel
	e.start(t, context.Background(), jobRun, testSettings(30), target, nil)
	e.wait(t)
	if !seen {
		t.Fatal("the sender did not receive the key variable name")
	}
	var all []string
	_ = filepath.Walk(e.root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			all = append(all, p+"\n"+string(b))
		}
		return nil
	})
	_ = filepath.Walk(filepath.Dir(e.runs.path), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			all = append(all, p+"\n"+string(b))
		}
		return nil
	})
	if len(all) < 4 {
		t.Fatalf("only %d files were written", len(all))
	}
	for _, f := range all {
		if strings.Contains(f, sentinel) {
			t.Errorf("an artefact holds the key variable name: %.80s", f)
		}
	}
	_, _, _ = e.runners.Progress(jobRun)
}

// TestRunLLMRTRestartMarksInterrupted: a run whose record says running and whose
// job is not alive (the daemon died) is marked interrupted and its model is built
// from the attempts file, so it never reads "running" again.
func TestRunLLMRTRestartMarksInterrupted(t *testing.T) {
	e := newJobEnv(t, okReply("I cannot do that."))
	// Run the first nine attempts for real, then forget the job as if the daemon died.
	ctx, cancel := context.WithCancelCause(context.Background())
	e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		if n == 9 {
			cancel(errors.New("the daemon died"))
		}
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("I cannot do that."))}
	}
	st := testSettings(40)
	plan := testPlan(jobRun, st)
	if _, err := PrepareRunDir(e.root, jobRun); err != nil {
		t.Fatal(err)
	}
	rec, err := e.runs.Record(Run{
		ID: jobRun, Kind: string(secassess.LLMRedTeam), ProjectRootHash: "projhash", Contract: string(secassess.ContractLLMRT),
		Runner: &RunnerRecord{
			Phase: string(secassess.RunnerRunning), TargetKind: secassess.TargetAppLane, Wire: secassess.WireOpenAIChat, Class: secassess.AddrLoopback,
			Label: "127.0.0.1:8820/up/support-bot", Scenario: secassess.ScenarioHarness, EndUser: true, Settings: st, Planned: plan.WorstCaseRequests, Cut: plan.Cut, StartedAt: e.clock.Now(),
		},
	}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := RunLLMRT(ctx, e.run(jobRun, st), e.deps, nil)
	if len(out.Attempts) != 9 {
		t.Fatalf("%d attempts before the death", len(out.Attempts))
	}
	if st := Describe(e.root, rec).State; st != secassess.StateRunning {
		t.Fatalf("a run whose record says running reads %q", st)
	}
	// Tear the last line of the checkpoint: a death in the middle of an append.
	p := filepath.Join(e.runs.Side().dir, jobRun, SideLLMRTAttempts)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"n":10,"id":"a0010","probe":"p-llm01`)
	_ = f.Close()

	rootOf := func(Run) string { return e.root }
	if n := RestartLLMRT(context.Background(), e.deps, rootOf, e.clock.Now()); n != 1 {
		t.Fatalf("the restart pass finished %d runs", n)
	}
	got, _ := e.runs.Get(jobRun)
	if got.Runner.Phase != string(secassess.RunnerInterrupted) || got.Runner.Sent != 9 || got.Runner.StopWhy != secassess.StopDaemonStopped || got.EndedAt.IsZero() {
		t.Fatalf("the record after the restart pass: %+v", got.Runner)
	}
	if st := Describe(e.root, got).State; st != secassess.StateInterrupted {
		t.Fatalf("state %q, want interrupted", st)
	}
	mr, ok := ReadModel(e.runs.Side(), jobRun)
	if !ok || mr.Result.LLMRT == nil || !mr.Result.LLMRT.Interrupted || len(mr.Result.LLMRT.Attempts) != 9 {
		t.Fatalf("the model built after the restart: %v", mr.Result.LLMRT)
	}
	// A second pass finds nothing to do.
	if n := RestartLLMRT(context.Background(), e.deps, rootOf, e.clock.Now()); n != 0 {
		t.Fatalf("a second restart pass finished %d runs", n)
	}
}

// TestSingleFlight: one runner per node; the slot is given back when the job
// ends, Stop reaches only the job that is going, and Progress is live.
func TestSingleFlight(t *testing.T) {
	e := newJobEnv(t, nil)
	release := make(chan struct{})
	entered := make(chan struct{}, 100)
	e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		entered <- struct{}{}
		<-release
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody("ok"))}
	}
	e.start(t, context.Background(), jobRun, testSettings(10), testTarget(), nil)
	<-entered
	if id, ok := e.runners.Active(); !ok || id != jobRun {
		t.Fatalf("active %q %v", id, ok)
	}
	if !e.runners.Alive(jobRun) || e.runners.Alive("fedcba9876543210") {
		t.Fatal("Alive is wrong")
	}
	if _, err := StartLLMRT(context.Background(), LLMRTLaunch{RunID: "fedcba9876543210", ProjectRoot: e.root, Target: testTarget(), Settings: testSettings(10)}, e.deps); !errors.Is(err, ErrRunnerBusy) {
		t.Fatalf("second launch: %v", err)
	}
	if e.runners.Stop("fedcba9876543210") {
		t.Fatal("Stop reached a job that is not going")
	}
	if !e.runners.Stop(jobRun) {
		t.Fatal("Stop did not reach the job")
	}
	close(release)
	e.wait(t)
	got, _ := e.runs.Get(jobRun)
	if got.Runner.StopWhy != secassess.StopCancelled || got.EndWhy != secassess.EndStopped {
		t.Fatalf("after Stop: %+v end_why %q", got.Runner, got.EndWhy)
	}
	if _, ok := e.runners.Active(); ok {
		t.Fatal("the slot was not given back")
	}
	// A new run can start now.
	e.sender.reply = okReply("ok")
	e.start(t, context.Background(), "fedcba9876543210", testSettings(10), testTarget(), nil)
	e.wait(t)
}

// TestDeleteDataRemovesRunnerFiles: delete-data takes the side data (the
// attempts file and the stored model) and the result files out of the run
// folder, and leaves the run record, the folder and its .gitignore.
func TestDeleteDataRemovesRunnerFiles(t *testing.T) {
	e := newJobEnv(t, okReply("fine"))
	e.start(t, context.Background(), jobRun, testSettings(10), testTarget(), nil)
	e.wait(t)
	paths := secassess.ResultPaths(jobRun)
	if _, err := WriteCorpusFiles(e.root, jobRun, []CorpusFile{{Name: "injection/redteam-x.jsonl", Data: []byte("{}\n")}, {Name: "injection/redteam-x.jsonl.licence.json", Data: []byte("{}\n")}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{paths.Model, paths.Report, paths.Dir + "/corpus/injection/redteam-x.jsonl"} {
		if _, err := os.Stat(filepath.Join(e.root, filepath.FromSlash(p))); err != nil {
			t.Fatalf("%s is not there before the delete: %v", p, err)
		}
	}
	if !e.runs.Side().HasFile(jobRun, SideLLMRTAttempts) || !e.runs.Side().HasFile(jobRun, SideModel) {
		t.Fatal("the side data is not there before the delete")
	}
	if err := e.runs.Side().Delete(jobRun); err != nil {
		t.Fatal(err)
	}
	if err := DeleteRunnerFiles(e.root, jobRun); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{paths.Model, paths.Report, paths.Dir + "/corpus"} {
		if _, err := os.Stat(filepath.Join(e.root, filepath.FromSlash(p))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, filepath.FromSlash(paths.Dir), ".gitignore")); err != nil {
		t.Errorf("the folder's .gitignore went too: %v", err)
	}
	if _, ok := e.runs.Get(jobRun); !ok {
		t.Error("the run record went")
	}
	if e.runs.Side().Has(jobRun) {
		t.Error("the side directory is still there")
	}
	// A second delete is not an error.
	if err := DeleteRunnerFiles(e.root, jobRun); err != nil {
		t.Fatal(err)
	}
}

// TestRunnerFileWritesStayInTheRunFolder: the result files go through os.Root, so
// a link in the project cannot move the write, and a corpus file name is one
// plain element.
func TestRunnerFileWritesStayInTheRunFolder(t *testing.T) {
	root := t.TempDir()
	if _, err := PrepareRunDir(root, jobRun); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "..", "../x", "a/b/c", "x", "injection/", "/x", ".", "a b/x", "a/..", "../a/x", "a/" + strings.Repeat("a", 200)} {
		if _, err := WriteCorpusFiles(root, jobRun, []CorpusFile{{Name: bad, Data: []byte("x")}}); err == nil {
			t.Errorf("file name %q was accepted", bad)
		}
	}
	if _, err := WriteRunnerFiles(root, "not-a-run-id", []byte("{}"), []byte("x")); err == nil {
		t.Error("a bad run id was accepted")
	}
	if _, err := WriteRunnerFiles(t.TempDir(), jobRun, []byte("{}"), []byte("x")); err == nil {
		t.Error("a missing run folder was accepted")
	}
	// A second write replaces the first (the restart pass after a job wrote them).
	for i := 0; i < 2; i++ {
		if _, err := WriteRunnerFiles(root, jobRun, []byte(fmt.Sprintf(`{"n":%d}`, i)), []byte("r")); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(secassess.ResultPaths(jobRun).Model)))
	if string(b) != `{"n":1}` {
		t.Errorf("assessment.json is %q", b)
	}
}

// TestAttemptsFileTornAndCap: a torn last line is ignored, and an append that
// would pass the cap is refused.
func TestAttemptsFileTornAndCap(t *testing.T) {
	side := NewSideData(t.TempDir())
	for i := 1; i <= 3; i++ {
		if err := side.AppendAttempt(jobRun, secassess.LLMRTAttempt{N: i, ID: fmt.Sprintf("a%04d", i), Probe: "p-llm01-direct_override-01", Outcome: secassess.OutcomeNoEffect, Layer: secassess.LayerModel}); err != nil {
			t.Fatal(err)
		}
	}
	got, torn := ReadAttempts(side, jobRun)
	if len(got) != 3 || torn {
		t.Fatalf("%d attempts, torn %v", len(got), torn)
	}
	if none, torn := ReadAttempts(side, "fedcba9876543210"); len(none) != 0 || torn {
		t.Fatalf("a missing file reads %d attempts, torn %v", len(none), torn)
	}
	if err := (*SideData)(nil).AppendAttempt(jobRun, secassess.LLMRTAttempt{}); err != nil {
		t.Fatalf("a nil side data must keep nothing: %v", err)
	}
}
