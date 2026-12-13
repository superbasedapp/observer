package secassesssvc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// box_job.go is the box assessment's job: Observer's own run of a project's scan
// in a box on a sandbox row the person chose. It shares the node's one runner
// slot with the LLM red team (Runners: one Observer-run job per node), the owner
// and restart pattern, and the single run record. Everything that touches a box
// or an engine is behind BoxDeps.Execute (the cmd layer owns it); this file owns
// the record, the single-flight claim, the checkpoint after every step, and the
// end: the trust path (secassess.BoxAssemble), the two result files, and the
// restart pass that finishes a run whose daemon died. Nothing here names a
// sandbox backend: the row is an id and a label the caller hands in.

// ErrBoxStopped is the cancel cause of the developer's Stop of a box job (the
// registry's ErrRunnerStopped).
var ErrBoxStopped = ErrRunnerStopped

// BoxLaunch is one run to start: the validated request and the choices the plan
// showed.
type BoxLaunch struct {
	RunID           string
	ProjectRoot     string
	ProjectRootHash string
	ProjectName     string
	// Request is the normalized request and Steps the steps that will run; Skipped
	// are the selected steps that will not, each recorded as not run.
	Request secassess.BoxRequest
	Steps   []secassess.BoxStep
	Skipped []secassess.BoxSkip
	// Row and Provider are the id and the label of the sandbox row the box will run
	// on (the party the project copy goes to).
	Row, Provider string
	// Minutes is the box lifetime the run was planned for.
	Minutes int
	// ShowUSD says the developer's cost display shows dollars; false (token usage) is
	// the safe default.
	ShowUSD bool
	// Extra is what the plan's rules decided for the run, boxes other than the scan
	// box (the hosts each may reach, the review's profile).
	Extra BoxExecExtra
	// Reported and Tenancy are the audit routing the run record keeps.
	Reported bool
	Tenancy  string
	Now      time.Time
}

// BoxExecIn is what the cmd layer's Execute is handed.
type BoxExecIn struct {
	RunID       string
	ProjectRoot string
	Request     secassess.BoxRequest
	Steps       []secassess.BoxStep
	// Nonce names this run's samples (lowercase hex, 16 characters).
	Nonce string
	// Extra is what the plan's rules decided for the other boxes.
	Extra BoxExecExtra
}

// BoxExecExtra is the part of a run the request cannot carry by itself: what the
// plan's rules decided for the other boxes (the hosts each may reach, the review's
// profile) and the row's placeholder prefix.
type BoxExecExtra struct {
	RunHosts, FetchHosts, ReviewHosts []string
	ReviewProfile                     string
	PlaceholderPrefix                 string
}

// BoxHooks are what Execute calls as it goes.
type BoxHooks struct {
	// Start says a step began; Done hands over a finished step (it is checkpointed
	// at once).
	Start func(step secassess.BoxStep)
	Done  func(raw secassess.BoxStepRaw)
	// Upload reports the upload's counts once the files are listed.
	Upload func(files int, bytes int64, excluded int)
	// Posture reports what a box was read back as (and whether it was accepted),
	// before any file goes in; the record names the box ("scan", "run", "fetch" or
	// "review").
	Posture func(p secassess.BoxPostureRecord)
	// Unscanned reports the files of a fetched repository the unpack did not write; the
	// record keeps them at once, so a run cut off still says its assessment is
	// incomplete.
	Unscanned func(u secassess.BoxUnscanned)
}

// BoxExecOut is what Execute returns.
type BoxExecOut struct {
	// Posture is what the box was read back as; nil when no box was made.
	Posture *secassess.BoxPostureRecord
	// StopWhy is "" when every step was tried, else "cancelled", "daemon_stopped",
	// "box_failed" or "posture_refused".
	StopWhy string
	// BoxesGone says every box the job made is confirmed deleted; BoxLeftover says a
	// box could not be confirmed deleted (it is in the hosted leftover list).
	BoxesGone   bool
	BoxLeftover bool
	// More are the readings of the run, fetch and review boxes (Posture is the scan
	// box's).
	More []secassess.BoxPostureRecord
	// RefRoot is this machine's copy of a fetched repository's files; the reference
	// check reads it and FinishBox removes it. "" for a run on the project's folder.
	RefRoot string
	// ExtraHosts are the extra hosts the run's boxes were allowed to reach, for the
	// report (secassess/box_hosts.go).
	ExtraHosts []secassess.BoxExtraHost
}

// BoxDeps are the injected ports of the job.
type BoxDeps struct {
	Runs    *Store
	Runners *Runners
	// Execute does everything that touches a box and an engine. It must delete the
	// boxes it made before it returns, whatever ctx says (it is handed a context
	// that ends with Stop or the daemon's stop and must clean up on a context of its
	// own), and it must do so on a panic too.
	Execute func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut
	// Cleanup deletes any box of a run that the ledger says may still exist (the
	// restart pass, and a job whose Execute panicked). It returns nil when none is
	// left, and an error when a box could not be confirmed deleted.
	Cleanup func(ctx context.Context, runID string) error
	// Redact is the redactor every box text goes through; nil applies none.
	Redact func(string) string
	// OnEnd is called once after the job ended and its result was written (the
	// content-free audit row). It is not called for a run the restart pass
	// finished.
	OnEnd func(ctx context.Context, run Run)
	Logf  func(msg string, kv ...any)
	// Now is the clock; PID and StartToken name the owner as LLMRTDeps does.
	Now        func() time.Time
	PID        func() int
	StartToken func(pid int) (string, bool)
	// Nonce returns the run's sample word (16 lowercase hex characters); nil reads
	// crypto/rand.
	Nonce func() string
}

func (d BoxDeps) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

// live is the dependency set the single-flight and owner checks share with the
// LLM red team.
func (d BoxDeps) live() LLMRTDeps {
	return LLMRTDeps{Runs: d.Runs, Runners: d.Runners, PID: d.PID, StartToken: d.StartToken}
}

// RunLive says the run's job is going on this node now: this process's registry
// has it, or another process that is still the owner.
func (d BoxDeps) RunLive(r Run) bool { return d.live().runLive(r) }

// LiveRun reports the run id of the Observer-run job going on this node now.
func (d BoxDeps) LiveRun() (string, bool) { return d.live().LiveRun() }

func (d BoxDeps) nonce() string {
	if d.Nonce != nil {
		return d.Nonce()
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (d BoxDeps) logf(msg string, kv ...any) {
	if d.Logf != nil {
		d.Logf(msg, kv...)
	}
}

// StartBox records the run, claims the node's one runner slot and starts the job
// on its own goroutine under a context derived from parent (the daemon's own: a
// daemon stop cancels it). The run is recorded with phase "running" before any
// box is made, so a run never exists unrecorded and never reads running after its
// daemon died (RestartBox fixes it).
func StartBox(parent context.Context, l BoxLaunch, d BoxDeps) (Run, error) {
	if d.Runs == nil || d.Runners == nil || d.Execute == nil {
		return Run{}, errors.New("secassesssvc.StartBox: the job has no run record, registry or executor")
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
		return Run{}, fmt.Errorf("secassesssvc.StartBox: %w", err)
	}
	cleanup, err := PrepareRunDir(l.ProjectRoot, l.RunID)
	if err != nil {
		return Run{}, fmt.Errorf("secassesssvc.StartBox: %w", err)
	}
	now := l.Now
	if now.IsZero() {
		now = d.now()
	}
	now = now.UTC()
	rec := &BoxRecord{
		Phase: string(secassess.RunnerRunning), Nonce: d.nonce(), StartedAt: now, Subdir: l.Request.Subdir,
		Row: l.Row, Provider: l.Provider, Minutes: l.Minutes, Source: "folder", ShowUSD: l.ShowUSD,
		ExtraHostsOff: l.Request.NoExtraHosts,
	}
	if l.Request.RepoURL != "" {
		rec.Source, rec.Repo, rec.Commit = "repository", l.Request.RepoURL, l.Request.Commit
		rec.Subdir = ""
	}
	if slices.Contains(l.Steps, secassess.BoxReview) {
		rec.ReviewModel = l.Request.ReviewModel
	}
	for _, s := range l.Steps {
		rec.Planned = append(rec.Planned, string(s))
	}
	rec.Owner = d.live().owner()
	run := Run{
		ID: l.RunID, Kind: string(secassess.BoxAssessment), ProjectRootHash: l.ProjectRootHash, ProjectName: l.ProjectName,
		ConfirmedAt: now, Reported: l.Reported, Tenancy: l.Tenancy, PromptVersion: "box.1", Audit: string(secassess.AuditNotAudited), Box: rec,
	}
	live := d.live()
	saved, err := d.Runs.RecordGuarded(run, now, func(existing []Run) error {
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
		return Run{}, fmt.Errorf("secassesssvc.StartBox: %w", err)
	}
	// The steps that will not run are on the checkpoint from the start, so every
	// ending (a finish, a stop, a restart) reports them.
	var raw []secassess.BoxStepRaw
	for _, sk := range l.Skipped {
		raw = append(raw, secassess.BoxStepRaw{Step: sk.Step, NotRunReason: sk.Code})
	}
	_ = d.Runs.Side().PutBoxRaw(l.RunID, raw)
	job.planned.Store(int64(len(l.Steps)))
	started = true
	go func() {
		defer d.Runners.release(job)
		runBox(ctx, job, l, saved, raw, d)
	}()
	return saved, nil
}

// safeExecute runs Execute and turns a panic into a box_failed outcome: the
// cmd layer's own deferred teardown has already run while the panic unwound, and
// the caller then asks Cleanup for any box the ledger still holds.
func safeExecute(ctx context.Context, d BoxDeps, in BoxExecIn, h BoxHooks) (out BoxExecOut, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			d.logf("security assessments: the box job stopped on an internal error", "panic", fmt.Sprint(r))
			out, panicked = BoxExecOut{StopWhy: secassess.BoxStopBoxFailed}, true
		}
	}()
	return d.Execute(ctx, in, h), false
}

// runBox is the goroutine's body: execute, checkpoint each step, finish.
func runBox(ctx context.Context, job *runnerJob, l BoxLaunch, rec Run, raw []secassess.BoxStepRaw, d BoxDeps) {
	var mu sync.Mutex
	lost := false
	var keptUnscanned *secassess.BoxUnscanned // the job's own copy of the files that were not scanned
	save := func() {
		mu.Lock()
		cp := append([]secassess.BoxStepRaw(nil), raw...)
		mu.Unlock()
		if err := d.Runs.Side().PutBoxRaw(l.RunID, cp); err != nil {
			d.logf("security assessments: the box checkpoint was not written", "error", err.Error())
			if errors.Is(err, ErrSideTooLarge) {
				mu.Lock()
				lost = true
				mu.Unlock()
				_, _, _ = d.Runs.Mutate(l.RunID, func(r *Run) error {
					if r.Box != nil {
						r.Box.CheckpointLost = true
					}
					return nil
				})
			}
		}
	}
	mutateErr := func(fn func(b *BoxRecord)) error {
		_, _, err := d.Runs.Mutate(l.RunID, func(r *Run) error {
			if r.Box != nil {
				fn(r.Box)
			}
			return nil
		})
		return err
	}
	mutate := func(fn func(b *BoxRecord)) { _ = mutateErr(fn) }
	hooks := BoxHooks{
		Start: func(step secassess.BoxStep) { mutate(func(b *BoxRecord) { b.Current = string(step) }) },
		Done: func(s secassess.BoxStepRaw) {
			mu.Lock()
			raw = append(raw, s)
			n := 0
			for _, r := range raw {
				if r.Ran || r.NotRunReason != "" {
					n++
				}
			}
			mu.Unlock()
			job.sent.Store(int64(n))
			save()
			mutate(func(b *BoxRecord) { b.Done, b.Current = n, "" })
		},
		Upload: func(files int, bytes int64, excluded int) {
			mutate(func(b *BoxRecord) { b.Files, b.Bytes, b.Excluded = files, bytes, excluded })
		},
		Posture: func(p secassess.BoxPostureRecord) {
			mutate(func(b *BoxRecord) {
				cp := p
				if p.Box == "" || p.Box == "scan" {
					b.Posture = &cp
					return
				}
				b.More = append(b.More, cp)
			})
		},
		Unscanned: func(u secassess.BoxUnscanned) {
			// The record never holds a raw name: the names are spelled out and bounded here,
			// by count and by size, whatever the executor handed over (capBox does it again,
			// and keeps nothing for a value that names no file).
			cp := secassess.NewBoxUnscanned(u.Total, u.Files)
			if cp.Any() {
				// The job keeps its own copy: the result is built from it whatever the record
				// managed to hold, so a write that fails cannot make the run read complete.
				mu.Lock()
				keptUnscanned = &cp
				mu.Unlock()
			}
			err := mutateErr(func(b *BoxRecord) { b.Unscanned = &cp })
			if err == nil || !cp.Any() {
				return
			}
			// The record would not take the list: it takes the count alone (a few bytes), so
			// a restart pass still says the assessment is incomplete.
			d.logf("security assessments: the files that were not scanned were not recorded with their names", "error", err.Error())
			count := secassess.BoxUnscanned{Total: cp.Total}
			if err := mutateErr(func(b *BoxRecord) { b.Unscanned = &count }); err != nil {
				d.logf("security assessments: the count of files that were not scanned was not recorded", "error", err.Error())
			}
		},
	}
	out, panicked := safeExecute(ctx, d, BoxExecIn{RunID: l.RunID, ProjectRoot: l.ProjectRoot, Request: l.Request, Steps: l.Steps, Nonce: rec.Box.Nonce, Extra: l.Extra}, hooks)
	// The result is written even when the context that ended the job is done.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if panicked && d.Cleanup != nil {
		// A panic leaves nothing known about the boxes: the ledger is asked.
		if err := d.Cleanup(fctx, l.RunID); err != nil {
			d.logf("security assessments: a box of a failed run could not be deleted", "error", err.Error())
			out.BoxLeftover = true
		} else {
			out.BoxesGone = true
		}
	}
	stop := out.StopWhy
	if stop == "" && ctx.Err() != nil {
		stop = secassess.StopCancelled
		if !errors.Is(context.Cause(ctx), ErrRunnerStopped) {
			stop = secassess.StopDaemonStopped
		}
	}
	// The hooks moved the record on while the job ran (the upload's counts, the
	// posture): the result is built from the record as it is now.
	if cur, ok := d.Runs.Get(l.RunID); ok && cur.Box != nil {
		rec = cur
	}
	mu.Lock()
	final := append([]secassess.BoxStepRaw(nil), raw...)
	wasLost := lost
	kept := keptUnscanned
	mu.Unlock()
	if wasLost && rec.Box != nil {
		rec.Box.CheckpointLost = true
	}
	if kept != nil && rec.Box != nil {
		// The job's copy is the whole list the hook was given (bounded), whatever the record
		// held: the report, the findings file and the step notes are built from it.
		cp := *kept
		rec.Box.Unscanned = &cp
	}
	updated, err := FinishBox(fctx, d, l.ProjectRoot, rec, final, out, stop, stop == secassess.StopDaemonStopped, d.now())
	if err != nil {
		d.logf("security assessments: the box assessment result was not written", "error", err.Error())
	}
	if d.OnEnd != nil {
		d.OnEnd(fctx, updated)
	}
}

// keepUnscannedCount puts the count of the files that were not scanned on a record that
// holds none: the record could not take the list while the job ran, so the run row and the
// import's check still say the run is incomplete. A record that holds the files is left alone.
func keepUnscannedCount(rec *BoxRecord, u *secassess.BoxUnscanned) {
	if u.Any() && !rec.Unscanned.Any() {
		rec.Unscanned = &secassess.BoxUnscanned{Total: u.Total}
	}
}

// FinishBox is the end of a job and the whole of the restart pass: it judges what
// the box returned (the trust path), writes report.md and findings.sarif into the
// run folder, and moves the record to its final phase. Planned steps with no
// result read as not run, with the reason the job ended for. Every finding that
// counted is in both files: none is left out to make anything fit.
func FinishBox(ctx context.Context, d BoxDeps, projectRoot string, run Run, raw []secassess.BoxStepRaw, out BoxExecOut, stopWhy string, interrupted bool, now time.Time) (Run, error) {
	b := run.Box
	if b == nil {
		return run, errors.New("secassesssvc.FinishBox: the run is not a box job")
	}
	now = now.UTC()
	have := map[secassess.BoxStep]bool{}
	for _, r := range raw {
		have[r.Step] = true
	}
	why := stopWhy
	if why == "" {
		why = "not_run"
	}
	for _, p := range b.Planned {
		if s := secassess.BoxStep(p); !have[s] {
			raw = append(raw, secassess.BoxStepRaw{Step: s, NotRunReason: why})
		}
	}
	// The steps read the folder the run was told to use (or the repository's files this
	// machine fetched), so the places findings cite are checked against it, on this
	// machine's own copy. The fetched copy is this run's alone: it is removed here.
	refRoot := projectRoot
	if b.Source == "repository" {
		refRoot = out.RefRoot
		if out.RefRoot != "" {
			defer func() { _ = os.RemoveAll(out.RefRoot) }()
		}
	}
	subdir := b.Subdir
	if b.Source == "repository" {
		subdir = ""
	}
	check, closeCheck := boxReferenceCheck(refRoot, subdir, now)
	defer closeCheck()
	steps := secassess.BoxAssemble(secassess.BoxAssembleIn{Raw: raw, Nonce: b.Nonce, Check: check, Redact: d.Redact})
	if check == nil {
		for i := range steps {
			if st := steps[i].Status; st == secassess.BoxStatusFound || st == secassess.BoxStatusNoneReported {
				steps[i].Notes = append(steps[i].Notes, "the places findings cite were not checked against a local copy of the files")
			}
		}
	}
	// A repository file the fetch unpack did not write was never scanned: the result says
	// the assessment is incomplete (the report, each step that answered, the run row).
	secassess.BoxNoteUnscanned(steps, b.Unscanned)
	if b.CheckpointLost && interrupted && len(steps) > 0 {
		steps[0].Notes = append(steps[0].Notes, "the checkpoint of this run was too large to keep in full, so a step finished before the run was cut off may be missing here")
	}
	posture := out.Posture
	if posture == nil {
		posture = b.Posture
	}
	more := out.More
	if len(more) == 0 {
		more = b.More
	}
	doc := secassess.BoxDoc{
		RunID: run.ID, Project: run.ProjectName, Provider: b.Provider, Subdir: b.Subdir, Files: b.Files, Bytes: b.Bytes, Excluded: b.Excluded,
		Steps: steps, Posture: posture, Started: b.StartedAt, Ended: now, StopWhy: stopWhy, Interrupted: interrupted,
		BoxesDeleted: out.BoxesGone, BoxLeftover: out.BoxLeftover,
		MoreBoxes: more, Source: b.Source, Repo: b.Repo, Commit: b.Commit, Unscanned: b.Unscanned,
		ShowUSD: b.ShowUSD, ExtraHosts: out.ExtraHosts, ExtraHostsOff: b.ExtraHostsOff,
	}
	md := secassess.BoxReportMarkdown(doc, d.Redact)
	sarif, _, unwritable := secassess.BoxSARIF(steps, b.Unscanned)
	var werr error
	if projectRoot != "" {
		werr = WriteBoxFiles(projectRoot, run.ID, []byte(md), sarif)
	} else {
		werr = ErrAbsent // the project's folder is gone: the record still ends
	}
	phase := secassess.RunnerEnded
	if interrupted {
		phase = secassess.RunnerInterrupted
	}
	recs := make([]BoxStepRec, 0, len(steps))
	kept := 0
	for _, s := range steps {
		dropped := 0
		for _, n := range s.Dropped {
			dropped += n
		}
		rec := BoxStepRec{
			Step: string(s.Step), Status: string(s.Status), Reason: s.Reason, Findings: len(s.Findings), Ignored: s.Ignored, Dropped: dropped,
			Engine: s.Engine, Version: s.Version, Seconds: s.Seconds, Files: s.Files, FilesGiven: s.FilesGiven, Skipped: s.Skipped, Copied: s.Copied,
			Exit: s.Exit, HasExit: s.HasExit,
		}
		if s.Review != nil {
			cost := s.Review.Cost
			rec.Model, rec.Comments, rec.Cost = s.Review.Model, len(s.Review.Comments), &cost
			rec.HostHTTP, rec.HostMessage = s.Review.HTTP, s.Review.HostMessage
			rec.Files = len(s.Review.Seen)
		}
		recs = append(recs, rec)
		kept += len(s.Findings)
	}
	updated, found, uerr := d.Runs.Mutate(run.ID, func(r *Run) error {
		if r.Box == nil {
			return nil
		}
		r.Box.Phase, r.Box.StopWhy, r.Box.EndedAt, r.Box.Current = string(phase), stopWhy, now, ""
		r.Box.Results, r.Box.Done = recs, len(recs)
		r.Box.BoxesGone, r.Box.BoxLeftover = out.BoxesGone, out.BoxLeftover
		r.Box.Findings, r.Box.Unwritable = kept, unwritable
		r.Box.CheckpointLost = b.CheckpointLost
		keepUnscannedCount(r.Box, b.Unscanned)
		if posture != nil {
			cp := *posture
			r.Box.Posture = &cp
		}
		r.Box.More = doc.MoreBoxes
		r.Box.ExtraHosts = boxHostNames(out.ExtraHosts)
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
		return run, fmt.Errorf("secassesssvc.FinishBox: %w", errors.Join(werr, uerr))
	}
	if werr != nil {
		return updated, fmt.Errorf("secassesssvc.FinishBox: %w", werr)
	}
	return updated, nil
}

// RestartBox is the restart pass: a run whose record says its box job is running
// and whose job is not going (its owner process stopped or died; a job another
// live process owns is left alone) has its boxes deleted, is marked interrupted
// and gets its result from the checkpoint. It reports how many runs it finished.
// rootOf resolves a run's project folder ("" when it is gone). A run is never
// left reading "running" after its daemon died, and a box is never left behind
// unseen: one that cannot be confirmed deleted is said so on the run and stays in
// the hosted leftover list.
func RestartBox(ctx context.Context, d BoxDeps, rootOf func(Run) string, now time.Time) int {
	live := d.live()
	n := 0
	for _, r := range d.Runs.All() {
		if r.Box == nil || !r.Box.Running() || live.runLive(r) {
			continue
		}
		out := BoxExecOut{}
		if d.Cleanup != nil {
			if err := d.Cleanup(ctx, r.ID); err != nil {
				d.logf("security assessments: a box of an interrupted run could not be deleted", "error", err.Error())
				out.BoxLeftover = true
			} else {
				out.BoxesGone = true
			}
		}
		root := ""
		if rootOf != nil {
			root = rootOf(r)
		}
		raw := ReadBoxRaw(d.Runs.Side(), r.ID)
		if _, err := FinishBox(ctx, d, root, r, raw, out, secassess.StopDaemonStopped, true, now); err != nil {
			d.logf("security assessments: an interrupted box run was not finished", "error", err.Error())
		}
		n++
	}
	return n
}

// boxHostNames are the names of the extra hosts a run allowed, for its record.
func boxHostNames(hosts []secassess.BoxExtraHost) []string {
	var out []string
	for _, e := range hosts {
		out = append(out, e.Host)
	}
	return out
}

// boxReferenceCheck is the reference check of a run: whether a place a finding cites
// is in this machine's own copy of the folder the run used. nil (and a no-op closer)
// when the copy cannot be opened, in which case the steps say the places were not
// checked.
func boxReferenceCheck(projectRoot, subdir string, now time.Time) (check func(secassess.BoxFinding) bool, closeFn func()) {
	if projectRoot == "" {
		return nil, func() {}
	}
	refRoot := projectRoot
	if subdir != "" {
		refRoot = filepath.Join(projectRoot, filepath.FromSlash(subdir))
	}
	rc, err := NewRefChecker(refRoot, now.Add(time.Minute), time.Now)
	if err != nil {
		return nil, func() {}
	}
	return func(f secassess.BoxFinding) bool {
		if f.Line == 0 {
			_, _, st := rc.Lines(f.Path, 1, 1)
			return st != secassess.LookupMissing
		}
		_, total, st := rc.Lines(f.Path, f.Line, f.Line)
		switch st {
		case secassess.LookupMissing:
			return false
		case secassess.LookupOK:
			return f.Line <= total
		}
		return true // a read budget used up proves nothing about the place
	}, rc.Close
}
