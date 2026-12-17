package secassesssvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// The service job of the API access test (lane A5). The pure core
// (internal/secassessapi) decides what to ask, how to read each answer and what
// the result says; this file starts the job, runs it under the node's one runner
// slot, and writes the result files and validates them. It has no net import: the
// injected sender (internal/secassessapinet, wired in cmd/observer) is the only
// code that dials, and the only code that holds a token.

// APIDeps are the injected ports of the job.
type APIDeps struct {
	// Runs is the run record and its side data.
	Runs *Store
	// Runners is the single-flight registry (SharedRunners): one Observer-run job at
	// a time on the node, whichever kind.
	Runners *Runners
	// Send is the egress seam. It applies the credential of the account slot to the
	// request and sends it to the validated loopback address; the job never sees a
	// credential.
	Send secassessapi.Sender
	// Clock is the job's clock; nil is the system clock.
	Clock LLMRTClock
	// Redact removes secrets from a text before it is stored; nil applies none.
	Redact func(string) string
	// Options builds the validator's options for a run.
	Options func(run Run) secassess.ValidateOptions
	// OnEnd is called once after the job ended and its result was written and
	// validated; never for a run the restart pass finished.
	OnEnd func(ctx context.Context, run Run)
	// Logf receives closed words about a failure of the job's own bookkeeping.
	Logf func(msg string, kv ...any)
	// PID and StartToken name this process (see LLMRTDeps).
	PID        func() int
	StartToken func(pid int) (string, bool)
}

// live is the owner and liveness logic the two Observer-run jobs share.
func (d APIDeps) live() LLMRTDeps {
	return LLMRTDeps{Runs: d.Runs, Runners: d.Runners, Clock: d.Clock, PID: d.PID, StartToken: d.StartToken, Logf: d.Logf}
}

// RunLive says the run's job is going on this node now.
func (d APIDeps) RunLive(r Run) bool { return d.live().runLive(r) }

// APILaunch is one run to start: the checked spec, address and accounts.
type APILaunch struct {
	RunID           string
	ProjectRoot     string
	ProjectRootHash string
	ProjectName     string
	// Input is what the core runs on: the parsed file (Spec), its project path
	// (SpecPath), the base address, the accounts' labels, the person's record ids,
	// the tick and the request limit. It holds no credential.
	Input secassessapi.Input
	// Reported and Tenancy are the audit routing the run record keeps.
	Reported bool
	Tenancy  string
	// Now stamps the run (zero reads as the clock's time).
	Now time.Time
}

// StartAPITest records the run, claims the node's one runner slot and starts the
// job on its own goroutine under a context derived from parent. The run is
// recorded with its phase "running" before the first request is sent.
func StartAPITest(parent context.Context, l APILaunch, d APIDeps) (Run, error) {
	if d.Runs == nil || d.Runners == nil || d.Send == nil {
		return Run{}, errors.New("secassesssvc.StartAPITest: the job has no run record, registry or sender")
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
		return Run{}, fmt.Errorf("secassesssvc.StartAPITest: %w", err)
	}
	cleanup, err := PrepareRunDir(l.ProjectRoot, l.RunID)
	if err != nil {
		return Run{}, fmt.Errorf("secassesssvc.StartAPITest: %w", err)
	}
	live := d.live()
	now := l.Now
	if now.IsZero() {
		now = live.clock().Now()
	}
	now = now.UTC()
	in := l.Input
	if in.MaxRequests <= 0 {
		in.MaxRequests = secassessapi.DefaultMaxRequests
	}
	planned := secassessapi.Estimate(in)
	info := &APIInfo{Spec: in.SpecPath, Base: in.Base.Label(), Ops: len(in.Spec.Ops), AllowChange: in.AllowChange, MaxRequests: in.MaxRequests, Records: in.RecordIDs}
	for _, slot := range secassessapi.Slots() {
		if a, ok := in.Accounts[slot]; ok {
			info.Accounts = append(info.Accounts, APIAccountRec{Slot: slot, Label: a.Label, Home: in.TokenHome, Token: secassessapi.HomeWords(in.TokenHome)})
		}
	}
	kind, _ := secassess.KindByID(string(secassess.APIAccessTest))
	run := Run{
		ID: l.RunID, Kind: string(secassess.APIAccessTest), ProjectRootHash: l.ProjectRootHash, ProjectName: l.ProjectName,
		ConfirmedAt: now, Reported: l.Reported, Tenancy: l.Tenancy, Contract: string(secassess.ContractPentest),
		PromptVersion: kind.PromptVersion, Audit: string(secassess.AuditNotAudited), Helper: secassess.HelperObserver,
		Runner: &RunnerRecord{
			Phase: string(secassess.RunnerRunning), TargetKind: "api", Wire: "openapi", Class: secassess.AddrLoopback,
			Label: in.Base.Label(), Planned: planned, StartedAt: now, Owner: live.owner(), API: info,
		},
	}
	rec, err := d.Runs.RecordGuarded(run, now, func(existing []Run) error {
		for _, r := range existing {
			if live.runLive(r) {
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
		return Run{}, fmt.Errorf("secassesssvc.StartAPITest: %w", err)
	}
	job.planned.Store(int64(planned))
	started = true
	go func() {
		defer d.Runners.release(job)
		runAPIJob(ctx, job, l, in, rec, d)
	}()
	return rec, nil
}

// runAPIJob is the goroutine's body: the checks, then the result.
func runAPIJob(ctx context.Context, job *runnerJob, l APILaunch, in secassessapi.Input, rec Run, d APIDeps) {
	// The core's request counter drives the run row's progress.
	send := func(c context.Context, r secassessapi.Request) secassessapi.Answer {
		a := d.Send(c, r)
		job.sent.Add(1)
		return a
	}
	if d.Redact != nil && in.Redact == nil {
		in.Redact = d.Redact
	}
	if in.Now == nil {
		in.Now = d.live().clock().Now
	}
	out := secassessapi.Run(ctx, in, send)
	// The result is written even when the context that ended the job is done.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	why := stopWhyOf(out.Stop)
	interrupted := false
	if out.Stop == secassess.StopCancelled && !errors.Is(context.Cause(ctx), ErrRunnerStopped) {
		why, interrupted = secassess.StopDaemonStopped, true
	}
	final, err := FinishAPITest(fctx, d, l.ProjectRoot, rec, in, out, why, interrupted, d.live().clock().Now())
	if err != nil && d.Logf != nil {
		d.Logf("security assessments: the API access test result was not written", "error", err.Error())
	}
	if d.OnEnd != nil {
		d.OnEnd(fctx, final)
	}
}

// stopWhyOf is the run record's stop word for the core's stop.
func stopWhyOf(stop string) string {
	if stop == "" {
		return secassess.StopCompleted
	}
	return stop
}

// FinishAPITest builds the run's result from its outcome, writes assessment.json,
// report.md and probes.jsonl into the run folder, stores the results file, moves
// the run record to its final phase and validates the file with the same
// validator the agent kinds use.
func FinishAPITest(ctx context.Context, d APIDeps, projectRoot string, run Run, in secassessapi.Input, out secassessapi.Outcome, stopWhy string, interrupted bool, now time.Time) (Run, error) {
	rr := run.Runner
	if rr == nil || rr.API == nil {
		return run, errors.New("secassesssvc.FinishAPITest: the run is not an API access test")
	}
	now = now.UTC()
	doc := secassessapi.BuildDoc(run.ID, in, out)
	file, merr := marshalAPIDoc(doc)
	logBytes, lerr := secassessapi.LogBytes(out)
	var werr error
	if merr == nil && lerr == nil && projectRoot != "" {
		_, werr = WriteAPIFiles(projectRoot, run.ID, file, []byte(secassessapi.ReportMarkdown(in, out)), logBytes)
	} else if merr == nil && lerr == nil {
		werr = ErrAbsent // the project's folder is gone: the record still ends
	}
	// The list of every check is a side file: a lost one loses a view, never a finding.
	_ = PutAPIResults(d.Runs.Side(), run.ID, secassessapi.BuildResults(in, out))
	counts := secassessapi.CountStates(out.Results)
	phase := secassess.RunnerEnded
	if interrupted {
		phase = secassess.RunnerInterrupted
	}
	updated, found, uerr := d.Runs.Mutate(run.ID, func(r *Run) error {
		if r.Runner == nil {
			return nil
		}
		r.Runner.Phase, r.Runner.Sent, r.Runner.StopWhy, r.Runner.EndedAt = string(phase), out.Sent, stopWhy, now
		if a := r.Runner.API; a != nil {
			a.Answered, a.Found, a.Clear, a.NotChecked, a.Skipped, a.NotApplicable = out.Answered, counts.Found, counts.Clear, counts.NotChecked, counts.Skipped, counts.NotApplicable
		}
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
		return run, fmt.Errorf("secassesssvc.FinishAPITest: %w", errors.Join(merr, lerr, werr, uerr))
	}
	if err := errors.Join(merr, lerr, werr); err != nil {
		return updated, fmt.Errorf("secassesssvc.FinishAPITest: %w", err)
	}
	opts := secassess.DefaultValidateOptions(secassess.ContractPentest, run.ID)
	if d.Options != nil {
		opts = d.Options(updated)
	}
	opts.TargetURL = in.Base.Origin
	_, vrec, verr := ValidateRun(ctx, d.Runs.Side(), ModelInput{ProjectRoot: projectRoot, Run: updated, Options: opts, Now: now})
	if verr != nil {
		return updated, fmt.Errorf("secassesssvc.FinishAPITest: %w", verr)
	}
	if err := d.Runs.SetValidation(run.ID, vrec); err != nil {
		return updated, fmt.Errorf("secassesssvc.FinishAPITest: %w", err)
	}
	updated.Validation = &vrec
	return updated, nil
}

// marshalAPIDoc is the pen test file's encoding: JSON without markup escaping.
func marshalAPIDoc(doc secassess.PentestDoc) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("secassesssvc.marshalAPIDoc: %w", err)
	}
	return buf.Bytes(), nil
}

// RestartAPITest is the restart pass of the API access test: a run whose record
// says its job is running and whose job is not going (its owner stopped hard) is
// marked interrupted. Its requests lived in the job's memory, so nothing was
// written for it: the record says so and the run reads "interrupted", never as a
// result. It reports how many runs it ended.
func RestartAPITest(d APIDeps, now time.Time) int {
	n := 0
	live := d.live()
	for _, r := range d.Runs.All() {
		if r.Kind != string(secassess.APIAccessTest) || !r.Runner.Running() || live.runLive(r) {
			continue
		}
		_, _, err := d.Runs.Mutate(r.ID, func(x *Run) error {
			if x.Runner == nil || !x.Runner.Running() {
				return nil
			}
			x.Runner.Phase, x.Runner.StopWhy, x.Runner.EndedAt = string(secassess.RunnerInterrupted), secassess.StopDaemonStopped, now.UTC()
			x.EndedAt = now.UTC()
			return nil
		})
		if err != nil && d.Logf != nil {
			d.Logf("security assessments: an interrupted API access test was not ended", "error", err.Error())
		}
		n++
	}
	return n
}

// ReadSpecFile reads the one OpenAPI file of a run's project, by its path under
// the project root. It reads nothing else: the path is one element list of plain
// names under the root (ReadResult goes through os.Root, so a link cannot leave
// it), and the file is bounded by secassessapi.MaxSpecBytes.
func ReadSpecFile(projectRoot, rel string) ([]byte, error) {
	data, err := ReadResult(projectRoot, rel, secassessapi.MaxSpecBytes)
	if err != nil {
		return nil, fmt.Errorf("secassesssvc.ReadSpecFile: %w", err)
	}
	return data, nil
}
