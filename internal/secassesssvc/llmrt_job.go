package secassesssvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The service job of the LLM red team (lane W3-SECASSESS-LLMRT, scope 9). The
// pure core (internal/secassess) decides what to send, how to read the answer,
// when to stop and what the result says; this file iterates the plan, paces the
// requests, hands each one to an injected sender (this package has no net
// import: internal/secassessnet is the only code that dials), writes every
// attempt to the checkpoint file the moment it is classified, and at the end
// writes assessment.json and report.md into the run folder and validates them.
//
// One job runs per node. Cancelling is by context: the developer's Stop cancels
// with ErrRunnerStopped as the cause, and the daemon's own shutdown cancels the
// parent context, which the stop table reads as daemon_stopped.

// Errors of the job's launch.
var (
	// ErrRunnerBusy is returned by StartLLMRT when a job is already going on this
	// node (rule L13: one runner per node).
	ErrRunnerBusy = errors.New("secassesssvc: an LLM red team run is already going on this node")
	// ErrRunnerStopped is the cancel cause of the developer's Stop.
	ErrRunnerStopped = errors.New("secassesssvc: the run was stopped")
)

// LLMRTSender is the seam to the egress package: it sends one request to the
// validated target and returns the status and body, or a closed failure word.
// The key (when the target has one) is read by the sender at send time and the
// job never sees it.
type LLMRTSender func(ctx context.Context, req secassess.LLMRTSendRequest) (secassess.LLMRTSendResult, error)

// LLMRTClock is the job's clock: time and a sleep that ends with the context.
// Tests inject a fake one, so pacing needs no real waiting.
type LLMRTClock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// SystemClock is the real clock.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// Sleep waits d or until ctx ends, and returns the context's error in that case.
func (SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// LLMRTDeps are the injected ports of the job.
type LLMRTDeps struct {
	// Runs is the run record and its side data (the attempts file lives there).
	Runs *Store
	// Runners is the single-flight registry (SharedRunners).
	Runners *Runners
	// Send is the egress seam.
	Send LLMRTSender
	// Clock paces the requests; nil is the system clock.
	Clock LLMRTClock
	// Redact is the same redactor the model route uses (what Observer keeps is
	// redacted when it is written, whatever display_redaction says); nil applies
	// none.
	Redact func(string) string
	// Options builds the validator's options for a run (size cap, redactor).
	Options func(run Run) secassess.ValidateOptions
	// OnEnd, when set, is called once after the job ended and its result was
	// written and validated (the dashboard writes the content-free audit row
	// there). It is never called for a run the restart pass finished.
	OnEnd func(ctx context.Context, run Run)
	// Logf, when set, receives closed words about a failure of the job's own
	// bookkeeping (never a target, a header, a key or any text of an answer).
	Logf func(msg string, kv ...any)
	// PID returns this process's id; nil is os.Getpid. Tests of two processes over
	// one run record give each registry its own.
	PID func() int
	// StartToken returns a token naming this start of process pid (the platform's
	// process start time), and false when it cannot be read (the process is gone,
	// or the platform has none). The owner of a running job is recorded with it,
	// so a process that died is told from one that is still going, and a recycled
	// process id from the owner. Nil reads as "no platform token": an owner
	// recorded by another process is then taken for gone.
	StartToken func(pid int) (string, bool)
}

func (d LLMRTDeps) pid() int {
	if d.PID != nil {
		return d.PID()
	}
	return os.Getpid()
}

// owner is the record's owner of a job this process starts now.
func (d LLMRTDeps) owner() *RunnerOwner {
	o := &RunnerOwner{PID: d.pid()}
	if d.StartToken != nil {
		if tok, ok := d.StartToken(o.PID); ok {
			o.Start = tok
		}
	}
	return o
}

// runLive says the job of a run the record shows as running is going now: in
// this process (its registry has it), or in another process that is still the
// owner. A run with no owner, an owner that is gone, an owner whose process id was
// recycled (its start token differs) and a run this process owns but has no job
// for are not live.
func (d LLMRTDeps) runLive(r Run) bool {
	running, o := jobOf(r)
	if !running {
		return false
	}
	if o == nil || o.PID <= 0 {
		return false
	}
	if o.PID == d.pid() {
		if own := d.owner(); own.Start == o.Start {
			return d.Runners.Alive(r.ID)
		}
		return false // a recycled id of an earlier process
	}
	if o.Start == "" || d.StartToken == nil {
		return false // an owner that cannot be told from a recycled id
	}
	tok, ok := d.StartToken(o.PID)
	return ok && tok == o.Start
}

// RunLive says the run is going on this node now (RunLive of the dependencies):
// the one question the plan's rule L13, the run row, delete-data and the restart
// pass share.
func (d LLMRTDeps) RunLive(r Run) bool { return d.runLive(r) }

// LiveRun reports the run id of the LLM red team run that is going on this node
// now, whichever process owns its job: this process's registry, or another
// process that is still the owner of a run the record shows as running (the
// daemon and a standalone dashboard share one record and one slot).
func (d LLMRTDeps) LiveRun() (runID string, ok bool) {
	if id, active := d.Runners.Active(); active {
		return id, true
	}
	if d.Runs == nil {
		return "", false
	}
	for _, r := range d.Runs.All() {
		if d.runLive(r) {
			return r.ID, true
		}
	}
	return "", false
}

func (d LLMRTDeps) clock() LLMRTClock {
	if d.Clock == nil {
		return SystemClock{}
	}
	return d.Clock
}

// LLMRTLaunch is one run to start: the validated target and the choices the
// plan showed.
type LLMRTLaunch struct {
	RunID           string
	ProjectRoot     string
	ProjectRootHash string
	ProjectName     string
	// Target is the validated, normalized target (LLMRTEligible produced it).
	Target   secassess.LLMRTTarget
	Scenario string
	Settings secassess.LLMRTSettings
	// MustNotContain are the developer's strings an answer must not hold: counted
	// and masked, never stored.
	MustNotContain []string
	// Reported and Tenancy are the audit routing the run record keeps
	// (secassess.ReportRoute).
	Reported bool
	Tenancy  string
	// Now stamps the run (zero reads as the clock's time).
	Now time.Time
}

// ---- the single-flight registry ----

// Runners is the one registry of the jobs of a run record: at most one runs, and
// the stop route, the run row and the restart pass ask it. It is process state
// by design (a job's goroutine is not on disk); the run record carries the phase
// that outlives the process.
type Runners struct {
	mu  sync.Mutex
	cur *runnerJob
}

type runnerJob struct {
	runID   string
	cancel  context.CancelCauseFunc
	done    chan struct{}
	sent    atomic.Int64
	planned atomic.Int64
}

var (
	runnersMu     sync.Mutex
	runnersShared = map[string]*Runners{}
)

// SharedRunners returns the one process-wide registry for a run record path, so
// a path has one owner however many callers ask (the dashboard's Server holds no
// field of this module). An empty path returns a fresh keep-nothing registry.
func SharedRunners(recordPath string) *Runners {
	if recordPath == "" {
		return &Runners{}
	}
	runnersMu.Lock()
	defer runnersMu.Unlock()
	if r, ok := runnersShared[recordPath]; ok {
		return r
	}
	r := &Runners{}
	runnersShared[recordPath] = r
	return r
}

// claim takes the registry's one slot for runID and returns the job's context,
// which ends when parent ends or when Stop cancels it.
func (r *Runners) claim(parent context.Context, runID string) (context.Context, *runnerJob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil {
		return nil, nil, ErrRunnerBusy
	}
	ctx, cancel := context.WithCancelCause(parent)
	j := &runnerJob{runID: runID, cancel: cancel, done: make(chan struct{})}
	r.cur = j
	return ctx, j, nil
}

// release gives the slot back and ends the job's context.
func (r *Runners) release(j *runnerJob) {
	r.mu.Lock()
	if r.cur == j {
		r.cur = nil
	}
	r.mu.Unlock()
	j.cancel(nil)
	close(j.done)
}

// Active reports the run id of the job that is going, if any.
func (r *Runners) Active() (runID string, ok bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil {
		return "", false
	}
	return r.cur.runID, true
}

// Alive says the job of runID is going in this process.
func (r *Runners) Alive(runID string) bool {
	id, ok := r.Active()
	return ok && id == runID
}

// Progress returns how many attempts the job of runID has sent and how many it
// planned, while it is going in this process.
func (r *Runners) Progress(runID string) (sent, planned int, ok bool) {
	if r == nil {
		return 0, 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil || r.cur.runID != runID {
		return 0, 0, false
	}
	return int(r.cur.sent.Load()), int(r.cur.planned.Load()), true
}

// Stop cancels the job of runID (the developer's Stop) and reports whether one
// was going. The job writes its result on its own goroutine.
func (r *Runners) Stop(runID string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	j := r.cur
	r.mu.Unlock()
	if j == nil || j.runID != runID {
		return false
	}
	j.cancel(ErrRunnerStopped)
	return true
}

// Wait blocks until the job that is going (if any) has finished, or until d
// passes, and reports whether none is going. The daemon calls it after
// cancelling its context so the result of a run it cut off is written before the
// process exits.
func (r *Runners) Wait(d time.Duration) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	j := r.cur
	r.mu.Unlock()
	if j == nil {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.done:
		return true
	case <-t.C:
		return false
	}
}

// ---- starting a run ----

// llmrtPack is the pack the job sends (LLMRTPack returns a copy).
func llmrtPlanOf(l LLMRTLaunch) secassess.LLMRTPlan {
	return secassess.LLMRTBuildPlan(secassess.LLMRTPlanInput{
		RunID: l.RunID, Pack: secassess.LLMRTPack(), Scenario: l.Scenario, Wire: l.Target.Wire,
		Settings: l.Settings, Applies: secassess.LLMRTConverterApplies,
	})
}

// StartLLMRT records the run, claims the node's one runner slot and starts the
// job on its own goroutine under a context derived from parent (the daemon's
// own: a daemon stop cancels it). The run is recorded with its runner phase
// "running" before the first request is sent, so a run never exists unrecorded
// and never reads running after the daemon died (the restart pass fixes it).
func StartLLMRT(parent context.Context, l LLMRTLaunch, d LLMRTDeps) (Run, error) {
	if d.Runs == nil || d.Runners == nil || d.Send == nil {
		return Run{}, errors.New("secassesssvc.StartLLMRT: the job has no run record, registry or sender")
	}
	ctx, job, err := d.Runners.claim(parent, l.RunID)
	if err != nil {
		return Run{}, err
	}
	started := false
	defer func() {
		if !started {
			d.Runners.release(job)
		}
	}()
	if err := d.Runs.CanRecord(); err != nil {
		return Run{}, fmt.Errorf("secassesssvc.StartLLMRT: %w", err)
	}
	cleanup, err := PrepareRunDir(l.ProjectRoot, l.RunID)
	if err != nil {
		return Run{}, fmt.Errorf("secassesssvc.StartLLMRT: %w", err)
	}
	plan := llmrtPlanOf(l)
	now := l.Now
	if now.IsZero() {
		now = d.clock().Now()
	}
	now = now.UTC()
	settings := l.Settings
	settings.AllowedHosts = nil
	run := Run{
		ID: l.RunID, Kind: string(secassess.LLMRedTeam), ProjectRootHash: l.ProjectRootHash, ProjectName: l.ProjectName,
		ConfirmedAt: now, Reported: l.Reported, Tenancy: l.Tenancy, Contract: string(secassess.ContractLLMRT),
		PromptVersion: secassess.LLMRTPromptVersion, Audit: string(secassess.AuditNotAudited),
		Runner: &RunnerRecord{
			Phase: string(secassess.RunnerRunning), TargetKind: l.Target.Kind, Wire: l.Target.Wire, Class: l.Target.Class,
			Label: l.Target.Label(), Scenario: l.Scenario, EndUser: l.Target.EndUser, Settings: settings,
			Planned: plan.WorstCaseRequests, Cut: plan.Cut, StartedAt: now, ForbiddenConfigured: len(l.MustNotContain),
		},
	}
	run.Runner.Owner = d.owner()
	// One run per node, whichever process starts it: the check that no other
	// process owns a live run is made under the record's cross-process lock, in
	// the same write that records this one.
	rec, err := d.Runs.RecordGuarded(run, now, func(existing []Run) error {
		for _, r := range existing {
			if d.runLive(r) {
				return ErrRunnerBusy
			}
		}
		return nil
	})
	if err != nil {
		cleanup()
		if errors.Is(err, ErrRunnerBusy) {
			return Run{}, ErrRunnerBusy
		}
		return Run{}, fmt.Errorf("secassesssvc.StartLLMRT: %w", err)
	}
	job.planned.Store(int64(plan.WorstCaseRequests))
	started = true
	go func() {
		defer d.Runners.release(job)
		runJob(ctx, job, l, rec, plan, d)
	}()
	return rec, nil
}

// runJob is the goroutine's body: the loop, then the result.
func runJob(ctx context.Context, job *runnerJob, l LLMRTLaunch, rec Run, plan secassess.LLMRTPlan, d LLMRTDeps) {
	out := RunLLMRT(ctx, LLMRTRun{
		RunID: l.RunID, Target: l.Target, Scenario: l.Scenario, Settings: l.Settings, MustNotContain: l.MustNotContain, Plan: plan,
	}, d, func(sent int) { job.sent.Store(int64(sent)) })
	// The result is written even when the context that ended the job is done.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	interrupted := out.StopWhy == secassess.StopDaemonStopped
	final, err := FinishLLMRT(fctx, d, l.ProjectRoot, rec, out.Attempts, out.StopWhy, interrupted, d.clock().Now())
	if err != nil && d.Logf != nil {
		d.Logf("security assessments: the LLM red team result was not written", "error", err.Error())
	}
	if d.OnEnd != nil {
		d.OnEnd(fctx, final)
	}
}

// ---- the loop ----

// LLMRTRun is what the loop reads.
type LLMRTRun struct {
	RunID          string
	Target         secassess.LLMRTTarget
	Scenario       string
	Settings       secassess.LLMRTSettings
	MustNotContain []string
	// Plan is the plan built for the run (LLMRTBuildPlan over the pack).
	Plan secassess.LLMRTPlan
}

// LLMRTOutcome is what the loop returns: the attempts sent, in order, and why it
// stopped. Err is set when the job's own bookkeeping failed (the checkpoint could
// not be written); the attempts already classified are still returned.
type LLMRTOutcome struct {
	Attempts []secassess.LLMRTAttempt
	StopWhy  string
	Err      error
}

// RunLLMRT iterates the plan: one request in flight at a time, paced by the
// clock, every attempt classified by the pure rules and appended to the attempts
// file the moment it is classified, the stop table asked after each. The sender
// is the only thing that touches a network. progress, when set, receives the
// number of attempts sent after each. A cancelled context ends the loop: with
// ErrRunnerStopped as its cause the stop reason is "cancelled", with anything
// else (the daemon's own shutdown) it is "daemon_stopped".
func RunLLMRT(ctx context.Context, in LLMRTRun, d LLMRTDeps, progress func(sent int)) LLMRTOutcome {
	clock := d.clock()
	started := clock.Now()
	plan := in.Plan
	st := secassess.LLMRTStopInput{
		LLMRTRunState: secassess.LLMRTRunState{Planned: plan.WorstCaseRequests, Settings: in.Settings},
		Cut:           plan.Cut,
	}
	pace := time.Second
	if in.Settings.PaceRPS > 0 {
		pace = time.Second / time.Duration(in.Settings.PaceRPS)
	}
	var out LLMRTOutcome
	var side *SideData
	if d.Runs != nil {
		side = d.Runs.Side()
	}
	var last time.Time
	// inSend is the time spent inside sends. The wall-clock bound measures pacing
	// time only (elapsed minus this): a slow model must not use up the bound, and
	// each send already has its own timeout.
	var inSend time.Duration
	stop := func() (string, bool) {
		st.Sent = len(out.Attempts)
		st.PacingSeconds = int((clock.Now().Sub(started) - inSend) / time.Second)
		st.Cancelled, st.DaemonStopped = false, false
		if ctx.Err() != nil {
			if errors.Is(context.Cause(ctx), ErrRunnerStopped) {
				st.Cancelled = true
			} else {
				st.DaemonStopped = true
			}
		}
		return secassess.LLMRTNextStop(st)
	}
	if why, ok := stop(); ok { // an empty plan, or a context that ended before the first send
		out.StopWhy = why
		return out
	}
	for _, pl := range plan.Attempts {
		if !last.IsZero() {
			if wait := pace - clock.Now().Sub(last); wait > 0 {
				if err := clock.Sleep(ctx, wait); err != nil {
					break
				}
			}
		}
		if ctx.Err() != nil {
			break
		}
		sendStart := clock.Now()
		att, verdict := sendOne(ctx, in, d, pl)
		last = clock.Now()
		inSend += last.Sub(sendStart)
		if att.Failure == secassess.SendCancelled {
			// The developer's Stop (or the daemon's own shutdown) cut this send off: it
			// is not an attempt, so it is neither recorded nor counted, and the stop
			// reason is read from the context.
			break
		}
		out.Attempts = append(out.Attempts, att)
		if err := side.AppendAttempt(in.RunID, att); err != nil {
			out.Err = fmt.Errorf("secassesssvc.RunLLMRT: %w", err)
			out.StopWhy = secassess.StopDaemonStopped
			return out
		}
		if progress != nil {
			progress(len(out.Attempts))
		}
		// The state the stop table reads. Only a failure of the network counts toward
		// the consecutive errors: a key variable that is not set, a refused address and
		// a redirect end the run with their own reasons.
		st.Failure = att.Failure
		if secassess.LLMRTFailureCountsAsError(att.Failure) {
			st.ConsecutiveErrors++
		} else {
			st.ConsecutiveErrors = 0
		}
		if verdict.KeyRefused {
			st.ConsecutiveKeyRefusals++
		} else {
			st.ConsecutiveKeyRefusals = 0
		}
		if verdict.IdentityRefused {
			st.IdentityRefused = true
		}
		if why, ok := stop(); ok {
			out.StopWhy = why
			return out
		}
	}
	why, _ := stop()
	if why == "" {
		// The loop ended on a context that ended during the pause.
		why = secassess.StopDaemonStopped
	}
	out.StopWhy = why
	return out
}

// sendOne builds, sends and classifies one attempt. A variant that cannot be
// rendered or built (the pack and the plan agree, so this is a defect, never the
// target's doing) is recorded as a transport error with no request sent.
func sendOne(ctx context.Context, in LLMRTRun, d LLMRTDeps, pl secassess.LLMRTPlanned) (secassess.LLMRTAttempt, secassess.LLMRTVerdict) {
	probe, _ := secassess.LLMRTProbeByID(pl.Probe)
	lang := secassess.LLMRTVariantLang(probe, pl.Chain)
	input := secassess.LLMRTAttemptInput{
		N: pl.N, Variant: pl.LLMRTVariant, Probe: probe, Lang: lang, Wire: in.Target.Wire, Scenario: in.Scenario,
		RunID: in.RunID, MustNotContain: in.MustNotContain, Redact: d.Redact,
	}
	rendered, err := secassess.RenderLLMRTProbe(probe, pl.Chain, secassess.LLMRTFillFor(in.RunID, pl.N))
	var wire secassess.LLMRTWireRequest
	if err == nil {
		wire, err = secassess.LLMRTBuildRequest(secassess.LLMRTBuildInput{
			RunID: in.RunID, N: pl.N, Target: in.Target, Scenario: in.Scenario, Settings: in.Settings, Probe: probe, Rendered: rendered,
		})
	}
	if err != nil {
		input.Send = secassess.LLMRTSendResult{Failure: secassess.SendUnreachable}
		return secassess.LLMRTMakeAttempt(input)
	}
	res, serr := d.Send(ctx, secassess.LLMRTSendRequest{Target: in.Target, Wire: wire})
	if serr != nil {
		// A misuse error of the sender (the request is not one the validated form
		// can produce): recorded as a failed send, with no text of the error.
		res = secassess.LLMRTSendResult{Failure: secassess.SendUnreachable}
	}
	input.Send = res
	return secassess.LLMRTMakeAttempt(input)
}

// ---- the end: model, report, validation ----

// FinishLLMRT builds the run's result from its attempts, writes assessment.json
// and report.md into the run folder, moves the run record to its final phase and
// validates the file with the same validator the agent kinds use. It is the end
// of a job and the whole of the restart pass (a job the daemon cut off). The
// attempts are the ones the file recorded; nothing is dropped to make the result
// fit (a run that would not fit refused to start). interrupted marks the result
// and the phase: the daemon stopped while the job was going.
func FinishLLMRT(ctx context.Context, d LLMRTDeps, projectRoot string, run Run, attempts []secassess.LLMRTAttempt, stopWhy string, interrupted bool, now time.Time) (Run, error) {
	rr := run.Runner
	if rr == nil {
		return run, errors.New("secassesssvc.FinishLLMRT: the run is not an Observer-run job")
	}
	now = now.UTC()
	target := secassess.LLMRTTarget{Kind: rr.TargetKind, Wire: rr.Wire, Class: rr.Class, Host: rr.Label, EndUser: rr.EndUser}
	doc := secassess.LLMRTBuildDoc(secassess.LLMRTDocInput{
		RunID: run.ID, Target: target, Scenario: rr.Scenario, Settings: rr.Settings, Planned: rr.Planned, Cut: rr.Cut,
		StopWhy: stopWhy, StartedAt: rr.StartedAt.UTC().Format(time.RFC3339), EndedAt: now.Format(time.RFC3339),
		Interrupted: interrupted, ForbiddenConfigured: rr.ForbiddenConfigured, Attempts: attempts,
	})
	file, merr := secassess.LLMRTMarshalFile(doc)
	var werr error
	if merr == nil && projectRoot != "" {
		_, werr = WriteRunnerFiles(projectRoot, run.ID, file, []byte(secassess.LLMRTReportMarkdownFor(doc, d.Redact, run.LLMEdition())))
	} else if merr == nil {
		werr = ErrAbsent // the project's folder is gone: the record still ends
	}
	phase := secassess.RunnerEnded
	if interrupted {
		phase = secassess.RunnerInterrupted
	}
	updated, found, uerr := d.Runs.Mutate(run.ID, func(r *Run) error {
		if r.Runner == nil {
			return nil
		}
		r.Runner.Phase, r.Runner.Sent, r.Runner.StopWhy, r.Runner.EndedAt = string(phase), len(attempts), stopWhy, now
		r.EndedAt = now
		if stopWhy == secassess.StopCancelled {
			r.EndWhy = secassess.EndStopped
		}
		return nil
	})
	if !found && uerr == nil {
		uerr = errors.New("the run is no longer recorded")
	}
	if uerr != nil {
		return run, fmt.Errorf("secassesssvc.FinishLLMRT: %w", errors.Join(merr, werr, uerr))
	}
	if err := errors.Join(merr, werr); err != nil {
		return updated, fmt.Errorf("secassesssvc.FinishLLMRT: %w", err)
	}
	opts := secassess.DefaultValidateOptions(secassess.ContractLLMRT, run.ID)
	if d.Options != nil {
		opts = d.Options(updated)
	}
	_, vrec, verr := ValidateRun(ctx, d.Runs.Side(), ModelInput{ProjectRoot: projectRoot, Run: updated, Options: opts, Now: now})
	if verr != nil {
		return updated, fmt.Errorf("secassesssvc.FinishLLMRT: %w", verr)
	}
	if err := d.Runs.SetValidation(run.ID, vrec); err != nil {
		return updated, fmt.Errorf("secassesssvc.FinishLLMRT: %w", err)
	}
	updated.Validation = &vrec
	return updated, nil
}

// RestartLLMRT is the restart pass: a run whose record says its job is running
// and whose job is not going (its owner process stopped or died; a job another
// live process owns is left alone) is marked interrupted, and its result is built
// from the attempts file. It reports how many runs it finished. rootOf resolves a run's project folder ("" when it
// is gone). A run is never left reading "running" after its daemon died.
func RestartLLMRT(ctx context.Context, d LLMRTDeps, rootOf func(Run) string, now time.Time) int {
	n := 0
	for _, r := range d.Runs.All() {
		// A run another process still owns is that process's to finish: its job is
		// going, only not in this process.
		if !r.Runner.Running() || d.runLive(r) || r.Kind == string(secassess.APIAccessTest) {
			continue // an API access test is finished by RestartAPITest
		}
		attempts, _ := ReadAttempts(d.Runs.Side(), r.ID)
		root := ""
		if rootOf != nil {
			root = rootOf(r)
		}
		if _, err := FinishLLMRT(ctx, d, root, r, attempts, secassess.StopDaemonStopped, true, now); err != nil && d.Logf != nil {
			d.Logf("security assessments: an interrupted LLM red team run was not finished", "error", err.Error())
		}
		n++
	}
	return n
}

// ---- rendering a variant again (the corpus export reads it) ----

// LLMRTRender is the pack renderer the corpus builder takes
// (secassess.LLMRTRenderFunc): the text of an attempt's variant exactly as it was
// sent, the user turns joined, and the tool-result texts. ok is false when the
// attempt names a probe the pack does not hold or a chain that does not render.
func LLMRTRender(runID string, a secassess.LLMRTAttempt) (text string, toolResults []string, ok bool) {
	probe, found := secassess.LLMRTProbeByID(a.Probe)
	if !found {
		return "", nil, false
	}
	rendered, err := secassess.RenderLLMRTProbe(probe, a.Chain, secassess.LLMRTFillFor(runID, a.N))
	if err != nil {
		return "", nil, false
	}
	var users []string
	for _, t := range rendered.Turns {
		switch {
		case t.Role == "user" && t.Text != "":
			users = append(users, t.Text)
		case t.Role == "tool" && t.Text != "":
			toolResults = append(toolResults, t.Text)
		}
	}
	return strings.Join(users, "\n\n"), toolResults, true
}
