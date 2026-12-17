//go:build !sbo_omit_security

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/dataauthority"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/sectriage"
	"github.com/marmutapp/superbased-observer/internal/sectriage/triageconsent"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_triage.go is Code security sorting (lane S4, plan
// docs/plans/security-gap-closure-plan-2026-12-15.md section 3 S4; ledger
// TRIAGE-1): the configured judge sorts one project's open findings into
// likely real, cannot tell and likely false, each with a line and a reason.
// It reuses the explain flow's judge (security_feedback_judge.go: the
// [observability.judge] block, the one judge client, the secure egress for
// a remote judge; the existing "judge" egress lane), gated by
// security.feedback, its own signed accept bound to the model and the
// address (internal/sectriage/triageconsent), and JUDGE-1: code an
// organization owns, or whose owner is not known, goes only to a judge on
// this machine.
//
// It writes no finding, status, verdict or posture: the only thing it
// writes is the project's last run (<security dir>/triage/<root hash>.json),
// which orders the sorting card's list. The dashboard runs it in the
// background, one run at a time (triageRT); the CLI verbs are dash verbs
// over the same routes (dashverbs_secguard.go).

const (
	// triageCallTimeout bounds one judge call.
	triageCallTimeout = 90 * time.Second
	// triageMaxFileBytes is the largest file a window is cut from.
	triageMaxFileBytes = 4 << 20
	// triageRecordDir holds the per-project last runs.
	triageRecordDir = "triage"
	// triageMaxRecordBytes caps a recorded run's read (findings are never
	// capped, so a run is never cut; this only refuses a corrupt file).
	triageMaxRecordBytes = 256 << 20
)

// triageEnv is the selection, the security directory and the judge.
type triageEnv struct {
	dir   string
	judge *securityExplainJudge
}

// openTriageEnvAt opens the env for the config at configPath; not
// selected is dashapi.ErrTriageNotSelected.
func openTriageEnvAt(configPath string) (triageEnv, error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return triageEnv{}, err
	}
	if !securitySelected(componentSnapshotForConfig(cfg), securityFeedbackComponent) {
		return triageEnv{}, dashapi.ErrTriageNotSelected
	}
	resolved, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return triageEnv{}, err
	}
	dir := secposture.LayoutFor(resolved).Dir
	if dir == "" {
		return triageEnv{}, errors.New("triage: no security directory")
	}
	return triageEnv{dir: dir, judge: securityExplainJudgeFor(cfg)}, nil
}

func (e triageEnv) keyPath() string {
	return filepath.Join(filepath.Dir(e.dir), guardposture.KeyFilename)
}

func (e triageEnv) consent() triageconsent.Consent {
	key, err := guardposture.ReadKey(e.keyPath())
	if err != nil {
		return triageconsent.Consent{}
	}
	return triageconsent.Read(e.dir, key)
}

// accepted reports whether sorting is turned on for the configured judge.
func (e triageEnv) accepted() bool {
	return e.judge != nil && e.consent().AcceptedFor(e.judge.model, e.judge.baseURL)
}

// state is the card's state.
func (e triageEnv) state() dashapi.TriageState {
	st := dashapi.TriageState{
		Selected: true, NeededReal: sectriage.NeededRealFindings, LabelledReal: sectriage.LabelledRealFindings,
		DefaultOn: sectriage.LabelledRealFindings >= sectriage.NeededRealFindings,
		NotBuilt:  !judgeClientBuilt,
	}
	if e.judge == nil {
		return st
	}
	st.Model, st.Endpoint, st.Hosting = e.judge.model, triageconsent.Endpoint(e.judge.baseURL), e.judge.hosting
	st.AcceptText = triageconsent.Text(e.judge.model, e.judge.baseURL, e.judge.hosting)
	if c := e.consent(); c.AcceptedFor(e.judge.model, e.judge.baseURL) {
		st.Accepted, st.AcceptedOn = true, c.Surface
		st.AcceptedAt = c.AcceptedAt.UTC().Format(time.RFC3339)
	}
	st.Running = triageRT.running()
	return st
}

// accept turns sorting on for the configured judge.
func (e triageEnv) accept(surface string) error {
	if e.judge == nil {
		return dashapi.ErrTriageNoJudge
	}
	if e.accepted() {
		return nil
	}
	key, err := guardposture.LoadOrCreateKeyBeforePosture(e.keyPath())
	if err != nil {
		return err
	}
	_, err = triageconsent.Record(e.dir, surface, triageLocalAccount(), e.judge.model, e.judge.baseURL, time.Now(), key)
	return err
}

// triageLocalAccount is the account the accepting process runs as.
func triageLocalAccount() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// triageStore is the store surface sorting reads; it has no method that
// could change a finding.
type triageStore interface {
	ListSecFindings(ctx context.Context, f store.SecFindingFilter) ([]secfinding.Finding, error)
	ProjectCodeAuthority(ctx context.Context, root string) dataauthority.Authority
}

// triageOpenFindings lists every open finding of the project at root, in
// the Code security page's scope (repositories, not hosts or clouds), all
// pages: nothing is capped.
func triageOpenFindings(ctx context.Context, st triageStore, root string) ([]secfinding.Finding, error) {
	const page = 1000
	f := store.SecFindingFilter{
		ProjectRootHash: secposture.ProjectRootHash(root), Status: secfinding.Status("open"),
		ExcludeSubjectKinds: secsubject.Strings(secsubject.OnPage(secsubject.PageInfrastructure)),
		Sort:                store.SecSortSeverity, Desc: true, Limit: page,
	}
	var out []secfinding.Finding
	for {
		rows, err := st.ListSecFindings(ctx, f)
		if err != nil {
			return nil, fmt.Errorf("triage: %w", err)
		}
		out = append(out, rows...)
		if len(rows) < page {
			return out, nil
		}
		f.Offset += page
	}
}

// triageItem is a finding as sorting sees it.
func triageItem(f secfinding.Finding) sectriage.Item {
	return sectriage.Item{
		FindingID: f.ID, RuleID: f.Rule.ID, Message: f.Message, Category: string(f.Category),
		Severity: string(f.Severity), Path: f.Location.RelPath, Line: f.Location.StartLine,
	}
}

// triageWithheld are the lines, per path, that a secret finding sits on.
func triageWithheld(fs []secfinding.Finding) map[string]map[int]bool {
	out := map[string]map[int]bool{}
	for _, f := range fs {
		if string(f.Category) != "secret" || f.Location.RelPath == "" || f.Location.StartLine < 1 {
			continue
		}
		m := out[f.Location.RelPath]
		if m == nil {
			m = map[int]bool{}
			out[f.Location.RelPath] = m
		}
		end := max(f.Location.EndLine, f.Location.StartLine)
		for n := f.Location.StartLine; n <= end; n++ {
			m[n] = true
		}
	}
	return out
}

// triageStep is one finding's place in a walk: its window, or why it is
// not sent.
type triageStep struct {
	item   sectriage.Item
	window sectriage.Window
	why    string
}

// triageWalk lists the project's open findings and calls fn once per
// finding, in path order (one file read at a time), with its window or why
// it is not sent. blocked, when set, is why nothing may go to the judge
// (every step then carries it). total is the number of findings. When fn
// returns false, or ctx ends, the walk stops and rest is the findings it
// did not hand over (the one fn refused included).
func triageWalk(ctx context.Context, st triageStore, root string, judge *securityExplainJudge, fn func(s triageStep, total int) bool) (total int, rest []sectriage.Item, blocked string, err error) {
	fs, err := triageOpenFindings(ctx, st, root)
	if err != nil {
		return 0, nil, "", err
	}
	if judge != nil {
		if ok, why := dataauthority.JudgeEgressAllowed(st.ProjectCodeAuthority(ctx, root), judge.baseURL, false); !ok {
			blocked = "Nothing from this project is sent: " + why + ". Choose a model on this machine to sort it."
		}
	}
	steps := make([]triageStep, len(fs))
	for i, f := range fs {
		steps[i] = triageStep{item: triageItem(f)}
	}
	order := make([]int, len(steps))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return steps[order[a]].item.Path < steps[order[b]].item.Path })
	withheld := triageWithheld(fs)
	// One scrubber for the walk, with the user's extra patterns (the judge's).
	redact := judge.redactor().String
	fr := newTriageFileReader(root)
	defer fr.close()
	restFrom := func(k int) []sectriage.Item {
		out := make([]sectriage.Item, 0, len(order)-k)
		for _, i := range order[k:] {
			out = append(out, steps[i].item)
		}
		return out
	}
	for k, i := range order {
		if err := ctx.Err(); err != nil {
			return len(fs), restFrom(k), blocked, err
		}
		s := steps[i]
		if ok, why := sectriage.Eligible(s.item); !ok {
			s.why = why
		} else if blocked != "" {
			s.why = blocked
		} else if content, why := fr.read(s.item.Path); why != "" {
			s.why = why
		} else {
			s.window, s.why = sectriage.Cut(s.item.Path, content, s.item.Line, withheld[s.item.Path], redact)
		}
		if !fn(s, len(fs)) {
			return len(fs), restFrom(k), blocked, nil
		}
	}
	return len(fs), nil, blocked, nil
}

// triageFileReader reads project files through an os.Root (no path leaves
// the project, symlinks included), keeping the last file read.
type triageFileReader struct {
	root    *os.Root
	err     error
	path    string
	content []byte
	why     string
}

func newTriageFileReader(root string) *triageFileReader {
	r, err := os.OpenRoot(root)
	return &triageFileReader{root: r, err: err}
}

func (r *triageFileReader) close() {
	if r.root != nil {
		_ = r.root.Close()
	}
}

// read returns rel's content, or why it cannot be shown.
func (r *triageFileReader) read(rel string) ([]byte, string) {
	if r.err != nil {
		return nil, "Not sent: the project folder cannot be read on this machine."
	}
	if rel == r.path {
		return r.content, r.why
	}
	r.path, r.content, r.why = rel, nil, ""
	f, err := r.root.Open(filepath.FromSlash(rel))
	if err != nil {
		r.why = "Not sent: the file cannot be read now (moved, deleted or outside the project)."
		return nil, r.why
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	switch {
	case err != nil || !info.Mode().IsRegular():
		r.why = "Not sent: the file cannot be read now (moved, deleted or outside the project)."
	case info.Size() > triageMaxFileBytes:
		r.why = fmt.Sprintf("Not sent: the file is larger than %d MiB.", triageMaxFileBytes>>20)
	default:
		b, err := io.ReadAll(io.LimitReader(f, triageMaxFileBytes+1))
		if err != nil {
			r.why = "Not sent: the file cannot be read now (moved, deleted or outside the project)."
		} else {
			r.content = b
		}
	}
	return r.content, r.why
}

// triageMarker is a fresh random fence id for one prompt.
func triageMarker() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("m%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// triagePreview shows what a run on root would send; nothing is sent.
func triagePreview(ctx context.Context, st triageStore, e triageEnv, root string) (sectriage.Preview, error) {
	if e.judge == nil {
		return sectriage.Preview{}, dashapi.ErrTriageNoJudge
	}
	p := sectriage.Preview{NotSent: []sectriage.Result{}}
	total, _, blocked, err := triageWalk(ctx, st, root, e.judge, func(s triageStep, _ int) bool {
		if s.why != "" {
			p.NotSent = append(p.NotSent, sectriage.Result{Item: s.item, Why: s.why})
			return true
		}
		p.ToSend++
		if p.Example == nil {
			p.Example = &sectriage.Example{
				FindingID: s.item.FindingID, RuleID: s.item.RuleID, Path: s.item.Path, Line: s.item.Line,
				Prompt: sectriage.Prompt(s.item, s.window, triageMarker()),
			}
		}
		return true
	})
	p.Findings, p.Blocked = total, blocked
	return p, err
}

// runTriage sorts root's open findings with the judge, one at a time,
// reporting progress; run is left done, failed or stopped. Before each
// finding is sent the run checks it may go on: stopped (the runner's
// Stop or Revoke, which also end ctx; nil for none) names a cause, and the
// accept is read again from disk, so turning sorting off anywhere (the
// command line, another process) stops it too. A stopped run keeps the
// answers it has; an answer cut off by the stop is not a model failure,
// and every finding it did not reach is listed as not sorted.
func runTriage(ctx context.Context, st triageStore, e triageEnv, root string, run *sectriage.Run, stopped func() string, progress func(done, total int)) {
	results := []sectriage.Result{}
	cause, cutOff := "", ""
	stopCause := func() string {
		if stopped != nil {
			if c := stopped(); c != "" {
				return c
			}
		}
		if ctx.Err() != nil {
			return sectriage.StopByYou
		}
		if !e.accepted() {
			return sectriage.StopTurnedOff
		}
		return ""
	}
	add := func(r sectriage.Result, total int) {
		results = append(results, r)
		if progress != nil {
			progress(len(results), total)
		}
	}
	total, rest, blocked, err := triageWalk(ctx, st, root, e.judge, func(s triageStep, total int) bool {
		if s.why != "" {
			add(sectriage.Result{Item: s.item, Why: s.why}, total)
			return true
		}
		if cause = stopCause(); cause != "" {
			return false
		}
		r := triageAsk(ctx, e.judge, s)
		if r.Answer == nil && ctx.Err() != nil {
			cause, cutOff = stopCause(), s.item.FindingID
			return false
		}
		add(r, total)
		return true
	})
	if err != nil && ctx.Err() != nil && cause == "" {
		cause, err = stopCause(), nil
	}
	run.Total, run.Done = total, len(results)
	for _, it := range rest {
		r := sectriage.Result{Item: it, Why: sectriage.NotSortedStopped}
		if ok, w := sectriage.Eligible(it); !ok {
			r.Why = w
		} else if blocked != "" {
			r.Why = blocked
		} else if it.FindingID == cutOff {
			r.Sent, r.Why = true, sectriage.NotSortedCutOff
		}
		results = append(results, r)
	}
	switch {
	case cause != "":
		run.State, run.StopCause = sectriage.RunStopped, cause
		run.Note = sectriage.StoppedNote(cause, run.Done, total)
	case err != nil:
		run.State, run.Error = sectriage.RunFailed, err.Error()
	default:
		run.State = sectriage.RunDone
	}
	run.FinishedAt = time.Now().UTC()
	run.Finish(results)
}

// triageAsk sends one finding's question and reads the answer.
func triageAsk(ctx context.Context, judge *securityExplainJudge, s triageStep) sectriage.Result {
	r := sectriage.Result{Item: s.item, Sent: true, Start: s.window.Start, End: s.window.End}
	cctx, cancel := context.WithTimeout(ctx, triageCallTimeout)
	defer cancel()
	reply, err := judge.complete(cctx, sectriage.Prompt(s.item, s.window, triageMarker()))
	if err != nil {
		if judgePromptTooLarge(err) {
			r.Sent = false
			r.Why = "Not sent: the question is over the model's size limit."
			return r
		}
		r.Why = "Not sorted: the model did not answer (" + err.Error() + ")."
		return r
	}
	a := sectriage.Parse(reply, s.window)
	r.Answer = &a
	return r
}

// triageRecordPath is root's last-run file.
func triageRecordPath(dir, root string) string {
	return filepath.Join(dir, triageRecordDir, secposture.ProjectRootHash(root)+".json")
}

// saveTriageRun records run atomically (0600, directories 0700).
func saveTriageRun(dir, root string, run sectriage.Run) error {
	b, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("triage: %w", err)
	}
	p := triageRecordPath(dir, root)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("triage: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-triage-*")
	if err != nil {
		return fmt.Errorf("triage: %w", err)
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, 0o600)
	}
	if werr == nil {
		werr = os.Rename(name, p)
	}
	if werr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("triage: %w", werr)
	}
	return nil
}

// loadTriageRun reads root's last run (nil when none).
func loadTriageRun(dir, root string) (*sectriage.Run, error) {
	f, err := os.Open(triageRecordPath(dir, root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("triage: %w", err)
	}
	defer func() { _ = f.Close() }()
	var run sectriage.Run
	if err := json.NewDecoder(io.LimitReader(f, triageMaxRecordBytes)).Decode(&run); err != nil {
		return nil, fmt.Errorf("triage: the last run's record cannot be read: %w", err)
	}
	return &run, nil
}

// triageStopWait is how long Stop and Revoke wait for the run in progress
// to finish (its model call is cancelled, so it ends at once).
const triageStopWait = 10 * time.Second

// triageRunner is the one run in progress (the dashboard's): its cancel,
// the cause a Stop or Revoke gave, and a channel closed once its record is
// saved.
type triageRunner struct {
	mu     sync.Mutex
	cur    *sectriage.Run
	cancel context.CancelFunc
	cause  string
	done   chan struct{}
}

var triageRT triageRunner

// running is a copy of the run in progress (nil when none).
func (t *triageRunner) running() *sectriage.Run {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur == nil {
		return nil
	}
	c := *t.cur
	return &c
}

// start begins one run on root in the background; ErrTriageBusy while
// another runs.
func (t *triageRunner) start(st triageStore, e triageEnv, root string) error {
	t.mu.Lock()
	if t.cur != nil {
		t.mu.Unlock()
		return dashapi.ErrTriageBusy
	}
	run := &sectriage.Run{
		ProjectRootHash: secposture.ProjectRootHash(root), Model: e.judge.model,
		Endpoint: triageconsent.Endpoint(e.judge.baseURL), Hosting: e.judge.hosting,
		StartedAt: time.Now().UTC(), State: sectriage.RunRunning,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.cur, t.cancel, t.cause, t.done = run, cancel, "", done
	t.mu.Unlock()
	go func() {
		defer close(done)
		defer cancel()
		final := *run
		runTriage(ctx, st, e, root, &final, t.stopCause, func(done, total int) {
			t.mu.Lock()
			t.cur.Done, t.cur.Total = done, total
			t.mu.Unlock()
		})
		if err := saveTriageRun(e.dir, root, final); err != nil && final.Error == "" {
			final.Error = err.Error()
		}
		t.mu.Lock()
		t.cur, t.cancel, t.done = nil, nil, nil
		t.mu.Unlock()
	}()
	return nil
}

// stopCause is the cause a Stop or Revoke gave ("" while none did).
func (t *triageRunner) stopCause() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cause
}

// stop stops the run in progress with cause, cancelling its model call,
// and waits (at most wait) until its record is saved. It reports whether a
// run was in progress.
func (t *triageRunner) stop(cause string, wait time.Duration) bool {
	t.mu.Lock()
	if t.cur == nil {
		t.mu.Unlock()
		return false
	}
	if t.cause == "" {
		t.cause = cause
	}
	cancel, done := t.cancel, t.done
	t.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(wait):
	}
	return true
}

// securityTriageDash is the sorting card's seam for the config at
// configPath.
func securityTriageDash(configPath string, database *sql.DB) *dashapi.SecurityTriage {
	env := func() (triageEnv, error) { return openTriageEnvAt(configPath) }
	accepted := func() (triageEnv, error) {
		e, err := env()
		if err != nil {
			return e, err
		}
		if e.judge == nil {
			return e, dashapi.ErrTriageNoJudge
		}
		if !e.accepted() {
			return e, dashapi.ErrTriageNotAccepted
		}
		return e, nil
	}
	return &dashapi.SecurityTriage{
		State: func(context.Context) dashapi.TriageState {
			e, err := env()
			if err != nil {
				return dashapi.TriageState{NeededReal: sectriage.NeededRealFindings, LabelledReal: sectriage.LabelledRealFindings}
			}
			return e.state()
		},
		Preview: func(ctx context.Context, root string) (sectriage.Preview, error) {
			e, err := env()
			if err != nil {
				return sectriage.Preview{}, err
			}
			return triagePreview(ctx, store.New(database), e, root)
		},
		Last: func(_ context.Context, root string) (*sectriage.Run, error) {
			e, err := env()
			if err != nil {
				return nil, err
			}
			return loadTriageRun(e.dir, root)
		},
		Accept: func(context.Context) error {
			e, err := env()
			if err != nil {
				return err
			}
			return e.accept("dashboard")
		},
		Revoke: func(context.Context) error {
			e, err := env()
			if err == nil {
				err = triageconsent.Revoke(e.dir)
			}
			// Turning it off stops the run in progress before this returns,
			// even when the accept could not be removed.
			triageRT.stop(sectriage.StopTurnedOff, triageStopWait)
			return err
		},
		Stop: func(context.Context) (bool, error) {
			return triageRT.stop(sectriage.StopByYou, triageStopWait), nil
		},
		Start: func(_ context.Context, root string) error {
			e, err := accepted()
			if err != nil {
				return err
			}
			if database == nil {
				return errors.New("triage: no database to read findings from")
			}
			return triageRT.start(store.New(database), e, root)
		},
	}
}
