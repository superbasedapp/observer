//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_run.go is one box assessment, start to finish: each box is made
// on the row the person chose, what it really got is read back and judged before any
// file or request goes in (a box with more network or less isolation than asked is
// deleted first), the files go in through the upload manifest, the daemon plants its
// per-run sample, each step runs, and every box is deleted before Run returns, on
// every path. Every step's answer is a BoxStepRaw: what the program said, never what
// the daemon decided; the judgement (the never-clean rule) is the pure core's, in the
// job.
//
// The boxes of a run, each made only when a step needs it:
//
//   - the fetch box, for a repository run: made from a profile that reaches the git
//     hosts and nothing else, used to fetch the pinned commit, and deleted before any
//     other box exists (security_assess_box_fetch.go);
//   - the scan box, for the static steps: no network, the project's files and the
//     daemon's own samples;
//   - the run box, for the project's tests and the app scan: made from a profile
//     that reaches the package hosts, the project's files and nothing else
//     (security_assess_box_runbox.go);
//   - the review box, for the model review: made from a profile that links the
//     model's key and reaches the model's host only; no project code runs in it
//     (security_assess_box_review.go).
//
// Ported from the fork's security_assess_box_run.go (11a583e... and 805bc6f5ef) with
// these changes: no connection is a named backend's (the row's own Open builds the
// client, and the run checks it can read a box's posture back before it makes one);
// the posture each box was read back as is judged by secassess.BoxJudgePosture from
// the row's own report, against that box's own ask (the fork trusted the create
// answer's words); a box lives no longer than the reservation (the run's work context
// ends at the box's deadline); a box is made only when a step needs one (a run of
// the secrets step alone makes none); a row that gave one box more than asked is not
// asked for another in the same run; and the fork's witness reports are not carried
// (the posture read-back is the check).

// boxScanEngine is one static step that runs in the scan box.
type boxScanEngine struct {
	// avail says whether the step's program can be used on this machine now.
	avail func(w *boxWire, cfg config.Config) dashapi.BoxEngineFact
	// run runs the step over the uploaded tree.
	run func(ctx context.Context, r *assessBoxRun, s *boxSession) dashapi.BoxStepRaw
}

// boxScanEngines are the in-box steps by step id; each engine's file registers
// itself, so a build without an engine's module has no entry (not installed).
var boxScanEngines = map[string]boxScanEngine{}

// boxPostureWait bounds the read-back of a box's posture.
const boxPostureWait = 30 * time.Second

// boxLeg is one box of a run once a step asked for it.
type boxLeg struct {
	kind boxKind
	box  *madeBox
	sess *boxSession
	// ctx is the context the in-box work runs under; it ends at the box's own
	// deadline.
	ctx    context.Context
	cancel context.CancelFunc
	// code is the closed reason every step that needs this box reports when it or its
	// upload failed ("" when ready); note is one plain sentence for it, already
	// redacted.
	code string
	note string
	// reached are the hosts the row read the box back as able to reach (none for a
	// box with no network).
	reached []string
}

// boxOpenFail is why the row's connection could not be used.
type boxOpenFail struct {
	stop, code, note string
	// posture is the refusal to record when the row's client cannot read a box back.
	posture *dashapi.BoxPosture
}

// assessBoxRun is the state of one assessment.
type assessBoxRun struct {
	w   *boxWire
	cfg config.Config
	in  dashapi.BoxRunIn
	h   dashapi.BoxRunHooks
	now func() time.Time

	// root is the real folder the upload's paths are relative to and m the upload
	// plan; planCode is the closed reason every step reports when the plan failed.
	root     string
	m        sandboxremote.Manifest
	planCode string
	// srcRoot is this machine's copy of a fetched repository ("" for a run on the
	// project's own folder).
	srcRoot string

	// stop is the run's stop word ("" when every step was tried).
	stop string

	// The row's connection, opened once: opened says it was tried, openFail why it
	// could not be used (nil when it can).
	opened   bool
	openFail *boxOpenFail
	openSaid bool
	row      boxRowDef
	conn     boxConn
	reader   sandboxremote.PostureReader
	maker    *boxMaker

	// legs are the boxes the run asked for, by kind.
	legs map[boxKind]*boxLeg
	// halted is the closed reason a posture refusal left: the row gave a box more
	// than asked, so it is not asked for another in this run.
	halted string
	// posture is what the scan box was read back as (nil when none was made); more
	// are the other boxes' readings.
	posture *dashapi.BoxPosture
	more    []dashapi.BoxPosture

	// flagged are the paths earlier steps reported something in (the review reads
	// them first); withheld are the paths the secrets step flagged (the review never
	// sends them).
	flagged, withheld map[string]bool
	// goModules: the tree is a Go project whose tests fetch modules (read when the run
	// box is made).
	goModules bool
	// reported: the upload hook has been called (the run box's upload is the same
	// files).
	reported bool
	// deleted: the delete ran (the deferred one then does nothing); leftover: a box
	// is not confirmed deleted.
	deleted, leftover bool
}

// leg returns the run's box of a kind, making its record on first ask.
func (r *assessBoxRun) leg(k boxKind) *boxLeg {
	if l := r.legs[k]; l != nil {
		return l
	}
	l := &boxLeg{kind: k}
	r.legs[k] = l
	return l
}

// runBoxAssessment does a whole assessment. Its name is not "run": the hook-path
// invariant follows methods by name, and a method called run is one the hook command
// names.
func (w *boxWire) runBoxAssessment(ctx context.Context, in dashapi.BoxRunIn, h dashapi.BoxRunHooks) dashapi.BoxRunOut {
	r := &assessBoxRun{w: w, cfg: w.liveConfig(), in: in, h: h, now: time.Now, legs: map[boxKind]*boxLeg{}}
	// A panic must not leave a box behind: the deferred delete runs on its own
	// context (secassesssvc asks the ledger again on the way out).
	defer func() {
		if !r.deleted {
			r.deleteBoxes(context.WithoutCancel(ctx))
		}
	}()
	fetchCode := ""
	if r.in.RepoURL != "" {
		fetchCode = r.fetchTree(ctx)
	}
	r.planTree(ctx, fetchCode)
	r.runSteps(ctx)
	gone := r.deleteBoxes(ctx)
	return dashapi.BoxRunOut{
		Posture: r.posture, More: r.more, StopWhy: r.stop, BoxesGone: gone && !r.leftover, BoxLeftover: r.leftover,
		RefRoot: r.srcRoot, ExtraHosts: r.extraHostsReached(),
	}
}

// planTree plans the copy of the project's folder (or of the fetched repository); a
// failure is every step's reason (the run goes on so each step says it was not run).
// A folder's plan is checked against the scope key the person was shown: a folder that
// changed shape since is not copied. A repository's scope key names the repository and
// the commit (there is no tree to name before the fetch), so the fetched tree is
// planned without it.
func (r *assessBoxRun) planTree(ctx context.Context, fetchCode string) {
	if r.in.RepoURL != "" {
		r.planFetched(ctx, fetchCode)
		return
	}
	m, root, err := boxPlanManifestSub(ctx, r.in.ProjectRoot, r.in.Subdir, r.cfg)
	switch {
	case err != nil:
		r.planCode = "upload_failed"
	case r.in.ScopeKey == "" || m.ScopeKey != r.in.ScopeKey:
		r.planCode = "scope_changed"
	default:
		r.m, r.root = m, root
	}
}

// planFetched plans the copy of a fetched repository. The tree is the daemon's own
// unpacked copy (regular files only, no .git), so it is listed as a plain folder
// whatever [terminal.sandbox.hosted] upload_non_git says about the person's own
// folders; the upload rules (the credential-shaped, link and size exclusions and the
// scope caps) apply as to any folder.
func (r *assessBoxRun) planFetched(ctx context.Context, fetchCode string) {
	switch {
	case fetchCode != "":
		r.planCode = fetchCode
		return
	case r.srcRoot == "":
		r.planCode = "fetch_failed"
		return
	case r.in.ScopeKey == "" || r.in.ScopeKey != secassess.BoxRepoScopeKey(r.in.RepoURL, r.in.Commit):
		r.planCode = "scope_changed"
		return
	}
	real, err := filepath.EvalSymlinks(r.srcRoot)
	if err != nil {
		r.planCode = "upload_failed"
		return
	}
	m, err := hostedPlanUpload(ctx, real, boxHome(), hostedUploadListing{NonGit: true, Ignore: r.cfg.Terminal.Sandbox.Hosted.UploadIgnore})
	if err != nil {
		r.planCode = "upload_failed"
		return
	}
	r.m, r.root = m, real
}

// runSteps runs each selected step, in the order the plan gave.
func (r *assessBoxRun) runSteps(ctx context.Context) {
	for _, step := range r.in.Steps {
		if ctx.Err() != nil {
			return
		}
		if r.h.Start != nil {
			r.h.Start(step)
		}
		started := r.now()
		raw := r.runStep(ctx, step)
		raw.Step = step
		r.noteFindings(step, raw)
		// A step that ran the project's code says how long that code took (the box's
		// own making and filling are not part of it); the others, the step's time.
		if raw.Seconds == 0 && step != string(secassess.BoxTests) && step != string(secassess.BoxDAST) {
			raw.Seconds = int(r.now().Sub(started).Seconds())
		}
		if r.h.Done != nil {
			r.h.Done(raw)
		}
	}
}

// runStep runs one step and returns its answer, through guardStep.
func (r *assessBoxRun) runStep(ctx context.Context, step string) dashapi.BoxStepRaw {
	return guardStep(step, func() dashapi.BoxStepRaw {
		spec, inBox := boxScanEngines[step]
		switch {
		case step == string(secassess.BoxSecrets):
			return r.runSecrets(ctx)
		case inBox:
			return r.runScanStep(ctx, step, spec)
		case step == string(secassess.BoxTests) || step == string(secassess.BoxDAST):
			return r.runRunBoxStep(ctx, step)
		case step == string(secassess.BoxReview):
			return r.runReview(ctx)
		}
		return boxNotRun(step, "not_installed")
	})
}

// guardStep runs one step's work. A panic in it (the model review's reply handling and
// the programs' output readers parse text a box or a model chose) is that step's own
// end: it reads as not run for box_failed, with one plain sentence, and the run goes on
// with its other steps and deletes its boxes as it always does. The panic's text is
// logged on this machine and never put in the report.
func guardStep(step string, work func() dashapi.BoxStepRaw) (raw dashapi.BoxStepRaw) {
	defer func() {
		if p := recover(); p != nil {
			slog.Warn("security assessments: a box step stopped on an internal error", "step", step, "panic", fmt.Sprint(p))
			raw = boxNotRun(step, "box_failed")
			raw.Notes = []string{"The step stopped on an internal error in Observer, so it has no result."}
		}
	}()
	return work()
}

// boxNotRun is a step that did not start, with its closed reason.
func boxNotRun(step, reason string) dashapi.BoxStepRaw {
	return dashapi.BoxStepRaw{Step: step, NotRunReason: reason}
}

// notReady is the answer of a step whose box is not ready: its closed reason and,
// when the box said why, the one plain sentence.
func notReady(step string, l *boxLeg) dashapi.BoxStepRaw {
	raw := boxNotRun(step, l.code)
	if l.note != "" {
		raw.Notes = []string{l.note}
	}
	return raw
}

// runScanStep makes and fills the scan box on first use and runs the step in it.
func (r *assessBoxRun) runScanStep(ctx context.Context, step string, spec boxScanEngine) dashapi.BoxStepRaw {
	l := r.scanBox(ctx)
	if l.sess == nil {
		return notReady(step, l)
	}
	if l.ctx.Err() != nil {
		return boxNotRun(step, "timeout")
	}
	return spec.run(l.ctx, r, l.sess)
}

// isoAsk is the isolation class asked of a row that offers several (the weakest the
// settings accept; the read-back judges the box either way). A row that offers one
// class is not asked.
func isoAsk(several bool, minRank int) vocab.IsoClass {
	if !several {
		return ""
	}
	for _, c := range []vocab.IsoClass{vocab.ClassProcess, vocab.ClassContainer, vocab.ClassUserspaceKernel, vocab.ClassHWVM} {
		if c.Rank() == minRank {
			return c
		}
	}
	return ""
}

// scanBox makes the scan box, reads its posture back, copies the tree in and plants
// the samples, once. The leg's sess is nil, with the reason in its code, when any of it
// failed.
func (r *assessBoxRun) scanBox(ctx context.Context) *boxLeg {
	l := r.leg(boxKindScan)
	if l.sess != nil || l.code != "" {
		return l
	}
	if r.planCode != "" {
		l.code = r.planCode
		return l
	}
	if !r.ensureOpen(ctx, l) {
		return l
	}
	ask := secassess.BoxPostureAsk{Net: secassess.BoxNetNone, MinIsoRank: r.in.MinIsoRank}
	spec := makeSpec{Kind: boxKindScan, Minutes: r.in.Minutes, Isolation: isoAsk(r.row.Several, r.in.MinIsoRank)}
	if !r.makeBox(ctx, l, spec, ask) {
		return l
	}
	if !r.fillBox(l, boxCanaryFiles(r.in.Steps, r.in.Nonce)) {
		l.sess = nil
	}
	return l
}

// fillBox copies the tree (and the samples) into a made box and reports the upload
// once. It reports whether the box may be used; a failure leaves the leg's code.
func (r *assessBoxRun) fillBox(l *boxLeg, canaries []sandboxremote.UploadFile) bool {
	files, bytesSent, err := uploadTree(l.ctx, l.sess, r.m, r.root, canaries)
	if err != nil {
		l.code = "upload_failed"
		return false
	}
	if r.h.Upload != nil && !r.reported {
		r.reported = true
		r.h.Upload(files, bytesSent, len(r.m.Excluded))
	}
	return true
}

// ensureOpen opens the row's connection on first use. It reports whether boxes may be
// made; when not, the leg carries the reason.
func (r *assessBoxRun) ensureOpen(ctx context.Context, l *boxLeg) bool {
	if !r.opened {
		r.opened = true
		r.openFail = r.open(ctx)
	}
	f := r.openFail
	if f == nil {
		return true
	}
	l.code, l.note = f.code, f.note
	r.stop = f.stop
	if f.posture != nil && !r.openSaid {
		r.openSaid = true
		r.recordPosture(l, *f.posture)
	}
	return false
}

// open finds the row, builds its client and checks the optional capability the row
// declared on the real client before any box is made: a client that cannot read a
// box's network and isolation back is never used.
func (r *assessBoxRun) open(ctx context.Context) *boxOpenFail {
	failed := &boxOpenFail{stop: secassess.BoxStopBoxFailed, code: "box_failed"}
	row, ok := r.w.rowByID(r.cfg, r.in.Row)
	if !ok {
		return failed
	}
	obs, err := hostedObserverDir()
	if err != nil {
		return failed
	}
	conn, err := row.Open(ctx)
	if err != nil {
		return failed
	}
	reader, ok := conn.Client.(sandboxremote.PostureReader)
	if !ok {
		why := "The sandbox's client cannot read a box's network and isolation back, so no box was made."
		return &boxOpenFail{
			stop: secassess.BoxStopPostureRefused, code: secassess.BoxStopPostureRefused,
			posture: &dashapi.BoxPosture{Accepted: false, Code: secassess.BoxRefusalPostureUnknown, Reason: why},
		}
	}
	r.row, r.conn, r.reader = row, conn, reader
	r.maker = &boxMaker{obsDir: obs, conn: conn, dailyMinutes: row.Caps.DailyBoxMinutes, now: r.now}
	return nil
}

// lifeFor is the lifetime of a box that asks for the given minutes on the run's row:
// lowered by the row's own life cap and the vendor's documented plan cap (the daily
// limit is applied when the box is made).
func (r *assessBoxRun) lifeFor(asked int) int {
	return boxLifeFor(asked, r.row.Caps, r.row.VendorMinutes)
}

// makeBox makes one box of the run, reads its posture back and judges it against the
// ask before anything goes in, and builds the session. It reports whether the box may
// be used; when not, the leg carries the closed reason.
func (r *assessBoxRun) makeBox(ctx context.Context, l *boxLeg, spec makeSpec, ask secassess.BoxPostureAsk) bool {
	if r.halted != "" {
		l.code = r.halted
		return false
	}
	if spec.Profile != "" && len(spec.AllowHosts) == 0 {
		// A box from a profile is asked for the hosts the plan showed; none is a plan
		// that did not reach this run, and a row may read an empty list as no list.
		r.failBox(l, secassess.BoxStopBoxFailed, "")
		return false
	}
	b, err := r.maker.create(ctx, r.in.RunID, spec)
	if err != nil {
		if r.recordRemains(spec.Kind) {
			r.leftover = true
		}
		r.failBox(l, secassess.BoxStopBoxFailed, sandboxremote.Redact(secassess.CleanText(err.Error(), 240), r.conn.Cred.Secrets()))
		return false
	}
	l.box = b
	l.ctx, l.cancel = context.WithDeadline(ctx, b.deadline)
	if !r.readBack(l, ask) {
		return false
	}
	sess, err := newBoxSession(l.ctx, r.conn.Client, b.id)
	if err != nil {
		r.failBox(l, secassess.BoxStopBoxFailed, "")
		return false
	}
	l.sess = sess
	return true
}

// readBack reads the box's posture back from the row and judges it against the ask.
// A box that got more than asked, or whose posture could not be read, is deleted
// before any file is uploaded, and the row is not asked for another box in this run.
// It reports whether the box may be used.
func (r *assessBoxRun) readBack(l *boxLeg, ask secassess.BoxPostureAsk) bool {
	pctx, cancel := context.WithTimeout(l.ctx, boxPostureWait)
	p, err := r.reader.Posture(pctx, l.box.id)
	cancel()
	got := secassess.BoxPostureGot{}
	if err == nil {
		got = secassess.BoxPostureGot{
			Net: secassess.BoxNet(p.Network), Hosts: p.Hosts, HostsKnown: p.HostsKnown,
			IsoRank: p.Isolation.Rank(), IsoKnown: p.Isolation != "" && p.Isolation.Rank() >= 0,
		}
	}
	v := secassess.BoxJudgePosture(ask, got)
	if err != nil {
		v = secassess.BoxPostureVerdict{Code: secassess.BoxRefusalPostureUnknown, Reason: "The sandbox could not say which network and isolation the box got, so it cannot be told to be as narrow as asked."}
	}
	r.recordPosture(l, dashapi.BoxPosture{
		Network: p.Network, Isolation: string(p.Isolation), Hosts: append([]string(nil), p.Hosts...), Accepted: v.OK,
		Code: v.Code, Reason: v.Reason, Described: secassess.CleanText(p.Described, 200),
	})
	if v.OK {
		l.reached = append([]string(nil), p.Hosts...)
		return true
	}
	// Deleted before anything is uploaded or run.
	r.stop, l.code, r.halted = secassess.BoxStopPostureRefused, secassess.BoxStopPostureRefused, secassess.BoxStopPostureRefused
	r.deleteLeg(context.WithoutCancel(l.ctx), l)
	return false
}

// recordPosture keeps what a box was read back as and tells the job: the scan box's
// reading is the run's own, the others' are named by their kind.
func (r *assessBoxRun) recordPosture(l *boxLeg, rec dashapi.BoxPosture) {
	if l.kind == boxKindScan {
		r.posture = &rec
	} else {
		rec.Box = string(l.kind)
		r.more = append(r.more, rec)
	}
	if r.h.Posture != nil {
		r.h.Posture(rec)
	}
}

// failBox says a box could not be made or used.
func (r *assessBoxRun) failBox(l *boxLeg, stop, note string) {
	r.stop, l.code, l.note = stop, "box_failed", ""
	if note != "" {
		l.note = "The sandbox said: " + note
	}
}

// recordRemains says a box's teardown record is still on disk (a create whose box
// could not be found or deleted).
func (r *assessBoxRun) recordRemains(k boxKind) bool {
	for _, rec := range hostedLoadRecords(r.maker.obsDir) {
		if rec.RunID == boxRecordID(r.in.RunID, k) {
			return true
		}
	}
	return false
}

// deleteLeg deletes the box of one leg. A box that is not confirmed gone stays in the
// leftover list.
func (r *assessBoxRun) deleteLeg(ctx context.Context, l *boxLeg) {
	if l.cancel != nil {
		l.cancel()
	}
	if l.box == nil {
		return
	}
	if l.box.delete(ctx) {
		l.box = nil
		return
	}
	r.leftover = true
}

// deleteBoxes deletes every box the run made and reports whether each is confirmed
// gone (true too when none was made).
func (r *assessBoxRun) deleteBoxes(ctx context.Context) bool {
	r.deleted = true
	for _, k := range boxKinds {
		if l := r.legs[k]; l != nil {
			r.deleteLeg(ctx, l)
		}
	}
	return !r.leftover
}
