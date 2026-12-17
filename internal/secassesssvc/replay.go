package secassesssvc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// Replay in a clean box (lane A2): the service half. A person asks for the
// replay of one finding of a finished penetration test; this file decides
// whether it may run (the ordered table of checks below), asks the box seam to
// start a clean copy of the app, sends the finding's stored attack and control
// requests itself, reads the answers against the finding's own condition and
// keeps the hash-chained record in the run's side data.
//
// What the box is and how it is made is not here: this package opens no socket
// and starts no process (imports_test). The box arrives as ReplayBoxer, built
// in internal/secassessreplay and wired by cmd.

// SideReplays is the side file a run's replay records live in. It sits beside
// the run record in the node's own data folder, which no box mounts.
const SideReplays = "replays.jsonl"

// maxSideReplays caps replays.jsonl. A record holds at most a few kilobytes
// (every text of a stored answer is capped), so this holds dozens; past it the
// oldest whole records are dropped, never part of one.
const maxSideReplays = 2 << 20

// ReplayLimits are the settings a replay runs under.
type ReplayLimits struct {
	// ReadyWait is how long the box waits for the app to answer (default 90s).
	ReadyWait time.Duration
	// CopyMaxBytes caps the throwaway copy of the workspace when the machine's
	// bubblewrap cannot overlay it (default 512 MiB).
	CopyMaxBytes int64
}

// The defaults of ReplayLimits.
const (
	DefaultReplayReadyWait = 90 * time.Second
	DefaultReplayCopyMax   = 512 << 20
)

func (l ReplayLimits) orDefault() ReplayLimits {
	if l.ReadyWait <= 0 {
		l.ReadyWait = DefaultReplayReadyWait
	}
	if l.CopyMaxBytes <= 0 {
		l.CopyMaxBytes = DefaultReplayCopyMax
	}
	return l
}

// ReplayBoxSpec is what the box is asked to start.
type ReplayBoxSpec struct {
	// Workspace is the project's folder on the host; the box lays a temporary
	// layer or a throwaway copy over it and never writes to it.
	Workspace string
	// Argv and Cwd are the run's recorded start command and its project-relative
	// folder ("" the root). Prepare are the project's preparation steps, present
	// only when the person ticked them at launch.
	Argv    []string
	Cwd     string
	Prepare [][]string
	// Port is the port the app answers on inside the box.
	Port int
	// More are the further addresses of a run of several, each started in the
	// same box beside the first: the run's start choice for each address, in
	// the order of the run's addresses. The box is ready when every one answers.
	More         []ReplayBoxApp
	ReadyWait    time.Duration
	CopyMaxBytes int64
}

// ReplayBoxApp is one further program of the box: what ReplayBoxSpec says for
// the first.
type ReplayBoxApp struct {
	Argv    []string
	Cwd     string
	Prepare [][]string
	Port    int
}

// ReplayBoxAnswer is what the app in the box answered, as read.
type ReplayBoxAnswer struct {
	Status  int
	Headers []secassess.ProbeHeader
	// Body is what was read of the body, at most 64 KiB; BodyTruncated says the
	// body was longer.
	Body          []byte
	BodyTruncated bool
	MS            int
}

// ReplayBoxSession is a running clean box.
type ReplayBoxSession interface {
	// Mode says how the workspace was laid out: "overlay" or "copy".
	Mode() string
	// ReadyMS is how long the app took to answer.
	ReadyMS() int
	// Do sends one request to the app, at the host name and port the run's
	// target names (the port of the address req.Origin names, when it names
	// one), and returns its answer. A redirect is not followed.
	Do(ctx context.Context, host string, req secassess.ReplayRequest) (ReplayBoxAnswer, error)
	// Close kills everything the box started and removes what it made.
	Close() error
}

// ReplayBoxer is the seam to the machine's box. Both methods say why they
// cannot in the reasons table's codes.
type ReplayBoxer interface {
	// Platform reports why this machine cannot start a clean box (nil: it can).
	Platform(ctx context.Context) *secassess.ReplayRefusal
	// Start makes the box and waits until the app answers.
	Start(ctx context.Context, spec ReplayBoxSpec) (ReplayBoxSession, *secassess.ReplayRefusal)
}

// ReplayInput is one replay request.
type ReplayInput struct {
	Run Run
	// ProjectRoot is the run's project folder ("" when it is no longer known).
	ProjectRoot string
	// Finding is the id of the finding to replay.
	Finding string
	Limits  ReplayLimits
	// Redact is the redactor stored texts go through (nil: none beyond the
	// replay's own JSON secret rule).
	Redact func(string) string
	// Now is the clock (nil: time.Now).
	Now func() time.Time
}

// Replay errors.
var (
	// ErrReplayBusy is returned when a replay of the run is already running.
	ErrReplayBusy = errors.New("secassesssvc: a replay of this run is already running")
	// ErrReplayNoStore is returned when there is nowhere to keep the record.
	ErrReplayNoStore = errors.New("secassesssvc: this build keeps no replay record")
)

// replayJobs is the process-wide registry of running replays: at most one per
// run, keyed by the side directory and run id.
var replayJobs = struct {
	mu sync.Mutex
	m  map[string]string // key -> replay id
}{m: map[string]string{}}

func replayKey(side *SideData, runID string) string {
	if side == nil {
		return "|" + runID
	}
	return side.dir + "|" + runID
}

// ReplayRunning returns the ids of the replays running for a run now.
func ReplayRunning(side *SideData, runID string) map[string]bool {
	replayJobs.mu.Lock()
	defer replayJobs.mu.Unlock()
	if id, ok := replayJobs.m[replayKey(side, runID)]; ok {
		return map[string]bool{id: true}
	}
	return nil
}

// ReplayJob is a replay that has been accepted and has an id; Run does it.
type ReplayJob struct {
	// ID is the replay's id, known before it runs.
	ID string
	in ReplayInput
	w  *replayWriter
	// side is the run's side data.
	side *SideData
}

// NewReplay accepts a replay of one finding: it mints the id and takes the
// run's one running-replay slot (ErrReplayBusy when it is taken). The caller
// calls Run, once, on a goroutine of its own. A nil side keeps nothing and
// refuses to start.
func NewReplay(side *SideData, in ReplayInput) (*ReplayJob, error) {
	if side == nil || side.dir == "" || !secassess.ValidRunID(in.Run.ID) {
		return nil, ErrReplayNoStore
	}
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("secassesssvc.NewReplay: %w", err)
	}
	id := "rp" + hex.EncodeToString(b[:])
	replayJobs.mu.Lock()
	defer replayJobs.mu.Unlock()
	key := replayKey(side, in.Run.ID)
	if _, busy := replayJobs.m[key]; busy {
		return nil, ErrReplayBusy
	}
	replayJobs.m[key] = id
	if in.Now == nil {
		in.Now = time.Now
	}
	in.Limits = in.Limits.orDefault()
	return &ReplayJob{ID: id, in: in, side: side, w: &replayWriter{side: side, runID: in.Run.ID, id: id}}, nil
}

func (j *ReplayJob) release() {
	replayJobs.mu.Lock()
	defer replayJobs.mu.Unlock()
	delete(replayJobs.m, replayKey(j.side, j.in.Run.ID))
}

// replayWriter appends the lines of one record.
type replayWriter struct {
	side  *SideData
	runID string
	id    string
	n     int
	prev  string
}

// replayFileMu serialises the read-modify-write of every replays.jsonl.
var replayFileMu sync.Mutex

func (w *replayWriter) add(kind string, at time.Time, data any) error {
	l, line, err := secassess.SealReplayLink(w.prev, w.id, w.n, kind, at, data)
	if err != nil {
		return err
	}
	replayFileMu.Lock()
	defer replayFileMu.Unlock()
	cur, _ := w.side.Get(w.runID, SideReplays)
	next := append(append([]byte(nil), cur...), line...)
	next = append(next, '\n')
	for len(next) > maxSideReplays {
		trimmed, ok := dropOldestReplay(next, w.id)
		if !ok {
			return ErrSideTooLarge
		}
		next = trimmed
	}
	if err := w.side.Put(w.runID, SideReplays, next); err != nil {
		return err
	}
	w.n++
	w.prev = l.Hash
	return nil
}

// dropOldestReplay removes the first whole record that is not keep's.
func dropOldestReplay(data []byte, keep string) ([]byte, bool) {
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte{'\n'})
	drop := ""
	for _, l := range lines {
		if id := replayLineID(l); id != "" && id != keep {
			drop = id
			break
		}
	}
	if drop == "" {
		return nil, false
	}
	var out bytes.Buffer
	for _, l := range lines {
		if replayLineID(l) == drop {
			continue
		}
		out.Write(l)
		out.WriteByte('\n')
	}
	return out.Bytes(), true
}

// replayLineID is the replay id a line of the file names ("" if it cannot be
// read).
func replayLineID(line []byte) string {
	const key = `"replay":"`
	i := bytes.Index(line, []byte(key))
	if i < 0 || i+len(key)+12 > len(line) {
		return ""
	}
	id := string(line[i+len(key) : i+len(key)+12])
	if secassess.ValidReplayID(id) {
		return id
	}
	return ""
}

// ReadReplays reads a run's replay records as the views a finding shows,
// checking each record's chain. A run with none returns none.
func ReadReplays(side *SideData, runID string) []secassess.ReplayView {
	data, ok := side.Get(runID, SideReplays)
	if !ok {
		return nil
	}
	return secassess.BuildReplayViews(data, ReplayRunning(side, runID))
}

// ReplayWorked reports, by finding id, whether the latest replay that was done
// for the finding reproduced it: the indicator held on the attack and not on
// the control, with the record intact. A finding whose latest replay was done
// and did not reproduce it reads false; one that was never replayed is absent.
// It records a fact and closes nothing.
func ReplayWorked(views []secassess.ReplayView) map[string]bool {
	out := map[string]bool{}
	for _, v := range views { // views are in the order the records started
		if v.State == secassess.ReplayStateReplayed && v.Chain.Intact {
			out[v.Finding] = v.Reproduced()
		}
	}
	return out
}

// ReplayRunEligible says whether a run may have a finding replayed at all: a
// finished penetration test run that an agent was started for. It is the
// first row of the table of checks and what the dashboard reads to offer the
// button.
func ReplayRunEligible(run Run) *secassess.ReplayRefusal {
	if run.Runner != nil {
		// An Observer-run job (the API access test) sent its requests itself: there is
		// no agent's claim to replay, only the test to run again.
		return &secassess.ReplayRefusal{Code: secassess.ReplayRunNotReplayable, Detail: "Observer sent this run's requests itself, so there is nothing to replay. Run the test again instead."}
	}
	if run.Contract != string(secassess.ContractPentest) || !run.IsStarted() || run.EndedAt.IsZero() {
		return &secassess.ReplayRefusal{Code: secassess.ReplayRunNotReplayable}
	}
	return nil
}

// ---- the replay itself ----

// replayRun is what the table of checks reads, filled in as the checks pass.
type replayRun struct {
	j     *ReplayJob
	model ModelRecord
	probe ProbesRecord
	plan  secassess.ReplayPlan
	root  string
	// start is the command in force; port the port the app answers on; host
	// the host name of the run's target.
	start secassess.StartPlan
	port  int
	host  string
	// more are the start plans of the run's further addresses, in the run's order.
	more []replayApp
	// hosts maps an address's origin to its host name, for the requests that name one.
	hosts map[string]string
}

// replayApp is one further address of the run with the plan it starts from.
type replayApp struct {
	plan secassess.StartPlan
	port int
}

// replayCheck is one row of the table of checks that run before the box
// starts. The first that refuses ends the replay with its code. Rows past
// "plan" read the plan the rows before them built.
type replayCheck struct {
	name  string
	check func(ctx context.Context, r *replayRun, box ReplayBoxer) *secassess.ReplayRefusal
}

var replayChecks = []replayCheck{
	{"run", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		return ReplayRunEligible(r.j.in.Run)
	}},
	{"model", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		m, ok := ReadModel(r.j.side, r.j.in.Run.ID)
		if !ok || m.Result.PT == nil || m.Truncated {
			return &secassess.ReplayRefusal{Code: secassess.ReplayNoModel}
		}
		r.model = m
		return nil
	}},
	{"plan", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		r.probe, _ = ReadProbes(r.j.side, r.j.in.Run.ID)
		plan, ref := secassess.PlanReplay(r.model.Result.PT, r.probe.Probes, r.j.in.Finding)
		if ref != nil {
			return ref
		}
		r.plan = plan
		return nil
	}},
	{"platform", func(ctx context.Context, _ *replayRun, box ReplayBoxer) *secassess.ReplayRefusal {
		return box.Platform(ctx)
	}},
	{"project", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		r.root = r.j.in.ProjectRoot
		if r.root == "" {
			return &secassess.ReplayRefusal{Code: secassess.ReplayProjectGone}
		}
		if fi, err := os.Stat(r.root); err != nil || !fi.IsDir() {
			return &secassess.ReplayRefusal{Code: secassess.ReplayProjectGone}
		}
		return nil
	}},
	{"audit", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		if r.j.in.Run.Audit == string(secassess.AuditChanged) {
			return &secassess.ReplayRefusal{Code: secassess.ReplayAuditNotClean}
		}
		return nil
	}},
	{"log", func(_ context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		return r.checkLog()
	}},
	{"start", func(ctx context.Context, r *replayRun, _ ReplayBoxer) *secassess.ReplayRefusal {
		return r.resolveStart(ctx)
	}},
}

// checkLog holds the live request log and helper files to what Observer
// recorded when it checked the result. The replay itself never reads the live
// log (its requests come from Observer's stored copies); this is the refusal
// for a log that was edited after the check, with the first record that
// differs when it can be named.
func (r *replayRun) checkLog() *secassess.ReplayRefusal {
	run := r.j.in.Run
	facts, raw := readProbeFacts(r.root, run)
	switch {
	case facts.Mode != secassess.HelperOn:
		return &secassess.ReplayRefusal{Code: secassess.ReplayNoLog}
	case facts.HelperState() != secassess.HelperIntact:
		return &secassess.ReplayRefusal{Code: secassess.ReplayHelperChanged, Detail: "The helper file or its settings no longer hash to what Observer wrote."}
	case facts.LogState != secassess.LogFileOK:
		return &secassess.ReplayRefusal{Code: secassess.ReplayLogUnavailable}
	}
	pr := r.probe
	edited := pr.LogEdited || (pr.LogBytes > 0 && (len(raw) < pr.LogBytes || sha256Hex(raw[:pr.LogBytes]) != pr.LogSHA))
	if !edited {
		return nil
	}
	return &secassess.ReplayRefusal{Code: secassess.ReplayLogChanged, Detail: r.firstDifference(facts.Log)}
}

// firstDifference names the first record the stored copy holds that the live
// log now says differently, "" when none of the stored records differs (the
// edit was somewhere the checked result does not cite).
func (r *replayRun) firstDifference(log secassess.ProbeLog) string {
	redact := r.j.in.Redact
	live := make(map[string]secassess.ProbeRecord, len(log.Records))
	for _, rec := range log.Records {
		live[rec.ID] = rec
	}
	for _, kept := range r.probe.Probes {
		now, ok := live[kept.ID]
		if !ok {
			return fmt.Sprintf("Record %s is no longer in the log.", kept.ID)
		}
		s := secassess.StoredProbe(now, redact)
		switch {
		case s.Status != kept.Status:
			return fmt.Sprintf("Record %s says status %d now and Observer recorded %d.", kept.ID, s.Status, kept.Status)
		case s.Method != kept.Method || s.Path != kept.Path:
			return fmt.Sprintf("Record %s now names a different request than Observer recorded.", kept.ID)
		case s.BodyExcerpt != kept.BodyExcerpt:
			return fmt.Sprintf("Record %s now holds a different answer than Observer recorded.", kept.ID)
		}
	}
	return "The edit is in a part of the log the checked result does not cite."
}

// resolveStart reads the commands the run was started with from the run's own
// record, the same way the plan chose them, and the ports they answered on: one
// for a run of one address, one per address for a run of several.
func (r *replayRun) resolveStart(ctx context.Context) *secassess.ReplayRefusal {
	run := r.j.in.Run
	targets := run.NamedTargets()
	starts := []string{run.Start}
	if len(run.Addresses) > 1 {
		starts = starts[:0]
		for _, a := range run.Addresses {
			starts = append(starts, a.Start)
		}
	}
	if len(targets) != len(starts) {
		if len(starts) > 1 {
			return &secassess.ReplayRefusal{Code: secassess.ReplayNoStart, Detail: "The recorded addresses can no longer be read."}
		}
		// A single-address run whose target no longer reads keeps the old path.
		targets = nil
	}
	var facts *secassess.ProjectFacts
	if survey, err := Survey(ctx, r.root); err == nil {
		f := secassess.AnalyzeProject(survey)
		facts = &f
	}
	plans := make([]secassess.StartPlan, len(starts))
	for i, choice := range starts {
		why := ""
		if len(starts) > 1 {
			why = targets[i].Name + ": "
		}
		plan, ref := r.planFor(choice, facts, why)
		if ref != nil {
			return ref
		}
		if !run.Prepare {
			plan.Prepare = nil
		}
		plans[i] = plan
	}
	r.start, r.port, r.host = plans[0], plans[0].Port, "localhost"
	r.hosts = map[string]string{}
	for i, t := range targets {
		r.hosts[t.Target.Origin()] = t.Target.Host
		if i == 0 {
			r.port, r.host = t.Target.PortNumber(), t.Target.Host
			continue
		}
		r.more = append(r.more, replayApp{plan: plans[i], port: t.Target.PortNumber()})
	}
	if r.port < 1 {
		return &secassess.ReplayRefusal{Code: secassess.ReplayNoStart}
	}
	return nil
}

// planFor is the start plan one start choice stands for: the project's own plan
// when the choice still names one, else the command and folder the choice's
// words give. lead names the address in a refusal of a run of several ("" for a
// run of one).
func (r *replayRun) planFor(choice string, facts *secassess.ProjectFacts, lead string) (secassess.StartPlan, *secassess.ReplayRefusal) {
	if strings.TrimSpace(choice) == "" {
		return secassess.StartPlan{}, &secassess.ReplayRefusal{Code: secassess.ReplayNoStart, Detail: strings.TrimSpace(lead + "No start command was recorded for it.")}
	}
	var plan secassess.StartPlan
	if facts != nil {
		if sel := secassess.SelectStart(secassess.PlanStarts(*facts), choice); sel.Plan != nil && sel.Error == "" {
			plan = *sel.Plan
		}
	}
	if len(plan.Argv) > 0 {
		return plan, nil
	}
	// The plan's file changed or is gone: the choice names the command and
	// its folder in plain words, which is all a start needs.
	cmd, cwd := choice, ""
	if i := strings.LastIndex(cmd, " (in "); i > 0 && strings.HasSuffix(cmd, ")") {
		cmd, cwd = cmd[:i], strings.TrimSuffix(cmd[i+len(" (in "):], ")")
	}
	argv, err := secassess.ParseStartEdit(cmd)
	if err != nil || (cwd != "" && !filepath.IsLocal(cwd)) {
		return secassess.StartPlan{}, &secassess.ReplayRefusal{Code: secassess.ReplayNoStart, Detail: lead + "The recorded start command can no longer be read."}
	}
	return secassess.StartPlan{Argv: argv, Cwd: cwd}, nil
}

// Run does the replay and keeps its record. It returns when the record is
// closed. A daemon stop (ctx) closes it as stopped. It never panics on a hostile
// answer: every text of an answer is capped and redacted before it is kept.
func (j *ReplayJob) Run(ctx context.Context, box ReplayBoxer) {
	defer j.release()
	now := j.in.Now
	r := &replayRun{j: j}
	started := false
	// open writes the record's first line: it names the finding and, once the
	// plan is known, what it is held to.
	open := func() bool {
		if started {
			return true
		}
		d := secassess.ReplayStartData{Finding: j.in.Finding}
		if r.plan.Finding != "" {
			d = secassess.ReplayStartData{Finding: r.plan.Finding, Title: r.plan.Title, When: r.plan.When, LogAttack: r.plan.LogAttack, LogControl: r.plan.LogControl, LogSetup: r.plan.LogSetup}
		}
		started = j.w.add(secassess.ReplayKindStart, now(), d) == nil
		return started
	}
	for _, c := range replayChecks {
		if ctx.Err() != nil {
			if open() {
				j.end(now(), secassess.ReplayOutcomeNotReplayed, &secassess.ReplayRefusal{Code: secassess.ReplayStopped}, nil)
			}
			return
		}
		ref := c.check(ctx, r, box)
		if c.name == "plan" || ref != nil {
			if !open() {
				return // nothing was written: there is no record to close
			}
		}
		if ref != nil {
			j.end(now(), secassess.ReplayOutcomeNotReplayed, ref, nil)
			return
		}
	}
	spec := ReplayBoxSpec{
		Workspace: r.root, Argv: r.start.Argv, Cwd: r.start.Cwd, Prepare: r.start.Prepare, Port: r.port,
		ReadyWait: j.in.Limits.ReadyWait, CopyMaxBytes: j.in.Limits.CopyMaxBytes,
	}
	for _, m := range r.more {
		spec.More = append(spec.More, ReplayBoxApp{Argv: m.plan.Argv, Cwd: m.plan.Cwd, Prepare: m.plan.Prepare, Port: m.port})
	}
	sess, ref := box.Start(ctx, spec)
	if ref != nil {
		j.end(now(), secassess.ReplayOutcomeNotReplayed, r.explainStartFailure(ref), nil)
		return
	}
	defer func() { _ = sess.Close() }()
	if err := j.w.add(secassess.ReplayKindBox, now(), secassess.ReplayBoxData{Mode: sess.Mode(), ReadyMS: sess.ReadyMS()}); err != nil {
		j.end(now(), secassess.ReplayOutcomeNotReplayed, &secassess.ReplayRefusal{Code: secassess.ReplayRecordFailed}, nil)
		return
	}
	j.sendAll(ctx, r, sess)
}

// explainStartFailure turns a start that did not answer into the needs row when
// the run's start plan lists a service a clean box does not have.
func (r *replayRun) explainStartFailure(ref *secassess.ReplayRefusal) *secassess.ReplayRefusal {
	switch ref.Code {
	case secassess.ReplayAppExited, secassess.ReplayAppNoAnswer, secassess.ReplayPrepareFailed:
		if len(r.start.Needs) > 0 {
			detail := "The start plan lists: " + strings.Join(r.start.Needs, ", ") + "."
			if ref.Detail != "" {
				detail += " " + ref.Detail
			}
			return &secassess.ReplayRefusal{Code: secassess.ReplayNeedsService, Detail: detail}
		}
	}
	return ref
}

// sendAll sends the setup steps, the attack and the control, keeps each answer
// and closes the record with the verdict.
func (j *ReplayJob) sendAll(ctx context.Context, r *replayRun, sess ReplayBoxSession) {
	now := j.in.Now
	redact := replayRedactor(j.in.Redact)
	send := func(kind, id, role string, req secassess.ReplayRequest) (secassess.ProbeRecord, *secassess.ReplayRefusal) {
		start := now()
		host := r.host
		if h, ok := r.hosts[req.Origin]; ok && req.Origin != "" {
			host = h
		}
		ans, err := sess.Do(ctx, host, req)
		if err != nil {
			if ctx.Err() != nil {
				return secassess.ProbeRecord{}, &secassess.ReplayRefusal{Code: secassess.ReplayStopped}
			}
			return secassess.ProbeRecord{}, &secassess.ReplayRefusal{Code: secassess.ReplaySendFailed, Detail: shortError(err)}
		}
		rec := storedAnswer(j.ID, id, role, start, req, ans, redact)
		if werr := j.w.add(kind, now(), rec); werr != nil {
			return rec, &secassess.ReplayRefusal{Code: secassess.ReplayRecordFailed}
		}
		return rec, nil
	}
	var setup []secassess.ReplayAnswer
	for i, s := range r.plan.Setup {
		rec, ref := send(secassess.ReplayKindSetup, fmt.Sprintf("S%d", i+1), "setup", s)
		if ref != nil {
			j.end(now(), secassess.ReplayOutcomeNotReplayed, ref, nil)
			return
		}
		setup = append(setup, secassess.ReplayAnswer{Status: rec.Status, Headers: rec.RespHeaders, BodyExcerpt: rec.BodyExcerpt, BodyBytes: rec.BodyBytes, MS: rec.MS})
	}
	attack, ref := send(secassess.ReplayKindAttack, "A", "attack", r.plan.Attack)
	if ref != nil {
		j.end(now(), secassess.ReplayOutcomeNotReplayed, ref, nil)
		return
	}
	control, ref := send(secassess.ReplayKindControl, "C", "control", r.plan.Control)
	if ref != nil {
		j.end(now(), secassess.ReplayOutcomeNotReplayed, ref, nil)
		return
	}
	v := r.plan.Judge(
		setup,
		secassess.ReplayAnswer{Status: attack.Status, Headers: attack.RespHeaders, BodyExcerpt: attack.BodyExcerpt, BodyBytes: attack.BodyBytes, MS: attack.MS},
		secassess.ReplayAnswer{Status: control.Status, Headers: control.RespHeaders, BodyExcerpt: control.BodyExcerpt, BodyBytes: control.BodyBytes, MS: control.MS},
	)
	j.end(now(), secassess.ReplayOutcomeReplayed, nil, &v)
}

// end closes the record. A record that cannot be closed is left without its
// closing line: it then reads as incomplete, never as a result.
func (j *ReplayJob) end(at time.Time, outcome string, ref *secassess.ReplayRefusal, v *secassess.ReplayVerdict) {
	d := secassess.ReplayEndData{Outcome: outcome, Verdict: v}
	if ref != nil {
		// A detail can quote the app's own first line of output, which may hold a
		// secret (a connection string, a token): it is kept redacted like every
		// other text of the record, not only when it is shown.
		d.Reason, d.Detail = ref.Code, replayRedactor(j.in.Redact)(ref.Detail)
	}
	_ = j.w.add(secassess.ReplayKindEnd, at, d)
}

// replayRedactor is the redactor a replay's texts go through: the JSON-field
// rule, then the configured redactor.
func replayRedactor(base func(string) string) func(string) string {
	return func(s string) string {
		s = secassess.ReplayJSONSecrets(s)
		if base != nil {
			s = base(s)
		}
		return s
	}
}

// storedAnswer is the stored form of one sent request and its answer: a log
// record, redacted, cleaned and capped like the helper's own.
func storedAnswer(replay, id, role string, at time.Time, req secassess.ReplayRequest, ans ReplayBoxAnswer, redact func(string) string) secassess.ProbeRecord {
	rec := secassess.ProbeRecord{
		ID: id, TS: at.UTC().Format(time.RFC3339Nano), Role: role, Replay: replay,
		Method: req.Method, Path: req.Path, Origin: req.Origin,
		ReqBodyBytes: len(req.Body), ReqBodyExcerpt: excerpt(req.Body, 1024),
		Sent: true, Status: ans.Status, RespHeaders: ans.Headers,
		BodyBytes: len(ans.Body), BodyTruncated: ans.BodyTruncated || len(ans.Body) > 1024, BodyExcerpt: excerpt(string(ans.Body), 1024), MS: ans.MS, Cost: 1,
	}
	for _, h := range req.Headers {
		rec.ReqHeaders = append(rec.ReqHeaders, secassess.ProbeHeader{N: h.Name, V: h.Value})
	}
	return secassess.StoredProbe(rec, redact)
}

// excerpt cuts s to at most n bytes at a character boundary.
func excerpt(s string, n int) string {
	if len(s) <= n {
		return strings.ToValidUTF8(s, "")
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "")
}

// shortError is an error as one short plain line: the reason the error gives
// for a person when it has one (a request that got no answer), else its text.
func shortError(err error) string {
	var plain interface{ PlainReason() string }
	if errors.As(err, &plain) {
		return plain.PlainReason()
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 160 {
		s = excerpt(s, 160)
	}
	return s
}
