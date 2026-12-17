package secassesssvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// secondpass.go is the orchestration of a pen test's second pass: the daemon's
// reconcile pass reads the run folder, asks the pure gate (secassess.EvaluateGate)
// whether the agent stopped with time and requests left and categories thin, and
// when it did (and the run was started with the setting on), types the second
// pass's task into the agent's own terminal, in the same box, under the run's
// total time box and request cap. It also records, for the run page, why a second
// pass ran or did not. The decision is a table (secondPassAuto); this file only
// gathers the facts through confined reads, applies the table's action through
// the injected ports and records the outcome on the run.
//
// Nothing here widens what the agent may do: the task is typed into a terminal
// the developer already launched, the request helper and its budget are the
// first pass's own, the time box ends the run the same way it always did.

// SecondPassPorts is the second pass's injected I/O. Only the daemon's loop sets
// it (Ports.SecondPass): the runs list never types into a terminal.
type SecondPassPorts struct {
	// Root resolves the project folder of a run ("" when it cannot be resolved).
	Root func(ctx context.Context, r Run) string
	// Send types one line of text into the run's terminal and presses Enter. An
	// error means nothing was sent.
	Send func(handle, text string) error
}

// secondPassEndWindow is how long after a run ended its second pass outcome is
// still written; an older run without one reads "No second pass was started".
const secondPassEndWindow = 2 * time.Hour

var secondPassMu sync.Mutex

// Errors a second pass start can return, as closed codes the route maps.
var (
	ErrSecondPassUnsupported = errors.New("secassesssvc: this kind has no second pass")
	ErrSecondPassNotLive     = errors.New("secassesssvc: the run's terminal is not open")
	ErrSecondPassAlreadyRan  = errors.New("secassesssvc: a second pass already ran")
	ErrSecondPassNoFirstPass = errors.New("secassesssvc: the agent has not written its report and assessment file yet")
	ErrSecondPassNotNeeded   = errors.New("secassesssvc: there is nothing left to test")
	ErrSecondPassNoPorts     = errors.New("secassesssvc: this process cannot start a second pass")
)

// SecondPassStanding is what the run folder says about a run's first pass at one
// moment.
type SecondPassStanding struct {
	Gate   secassess.GateResult
	Claims secassess.GateClaims
	// FirstPass says the agent wrote both its report and its assessment file.
	FirstPass bool
	// LastWrite is the newest modification time of the request log, the report and
	// the assessment file (zero when none can be read).
	LastWrite time.Time
}

// modTime is the modification time of a regular file under the root (zero when
// it is absent or not a regular file).
func modTime(root *os.Root, rel string) time.Time {
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return time.Time{}
	}
	return fi.ModTime()
}

// SecondPassKind reports whether a run is of a kind with a second pass and was
// launched under the request helper (without its log nothing can be said).
func SecondPassKind(r Run) bool {
	k, ok := secassess.KindByID(r.Kind)
	return ok && k.SecondPass
}

// StandingOf reads the gate for a run from its folder, as of now. A folder that
// cannot be read gives a standing whose gate says there is no log.
func StandingOf(root string, r Run, now time.Time) SecondPassStanding {
	st := SecondPassStanding{}
	k, _ := secassess.KindByID(r.Kind)
	preset := ""
	if r.Sets != nil {
		preset = r.Sets.Categories
	}
	in := secassess.GateInput{
		Categories: secassess.CategoriesInForce(k, preset), StartedAt: r.ConfirmedAt, TimeBoxMinutes: r.TimeBoxMinutes, Now: now,
	}
	if in.StartedAt.IsZero() {
		in.StartedAt = r.CreatedAt
	}
	p := secassess.ResultPaths(r.ID)
	if root == "" || p.Dir == "" {
		st.Gate = secassess.EvaluateGate(in)
		return st
	}
	facts := ReadProbeFacts(root, r)
	switch {
	case facts.LogState == secassess.LogFileOK:
		in.Log, in.LogOK = facts.Log, true
	case facts.LogState == secassess.LogFileAbsent && r.Helper == secassess.HelperOn:
		// The helper creates its log with the first request, so a log that is not
		// there yet is an empty one, not a missing one.
		in.LogOK = true
	}
	if budget, _, ok := ReadProbeBudget(root, r.ID); ok {
		in.Budget = budget
	}
	data, fi, err := readResultStat(root, p.Model, secassess.MaxModelBytesCeiling)
	model := err == nil && fi != nil && fi.Size() > 0
	if model {
		st.Claims = secassess.ReadGateClaims(data)
		in.Claims = st.Claims
		st.LastWrite = fi.ModTime()
	}
	report := false
	if rf, rerr := os.OpenRoot(root); rerr == nil {
		defer func() { _ = rf.Close() }()
		ok, _ := present(rf, p.Report)
		report = ok
		for _, rel := range []string{p.Report, p.ProbeLog} {
			if t := modTime(rf, rel); t.After(st.LastWrite) {
				st.LastWrite = t
			}
		}
	}
	st.FirstPass = model && report
	st.Gate = secassess.EvaluateGate(in)
	return st
}

// ---- the decision table ----

// secondPassFacts is what one decision reads.
type secondPassFacts struct {
	run   Run
	st    SecondPassStanding
	now   time.Time
	live  bool
	quiet bool
}

// secondPassAction is what a decision does.
type secondPassAction int

const (
	secondPassWait secondPassAction = iota
	secondPassStart
	secondPassRecord
)

// secondPassDecision is a row's answer: the action and, for a record, the reason.
type secondPassDecision struct {
	Action secondPassAction
	Why    string
}

// secondPassAuto is the ordered table the daemon's pass walks for a run whose
// second pass is not decided yet, top to bottom: the first row that holds
// decides. One test case per row (TestSecondPassAutoRows).
//
// While the terminal is open, a gate answer of "done" is left alone and not
// written down (the agent may still be working), and the page reads the live
// standing; the reason is recorded when the run ends, from the facts as of its
// end.
var secondPassAuto = []struct {
	Name string
	Hold func(f secondPassFacts) bool
	Do   func(f secondPassFacts) secondPassDecision
}{
	{"ended: no first pass", func(f secondPassFacts) bool { return !f.live && !f.st.FirstPass }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassRecord, secassess.SecondPassWhyNoReport}
	}},
	{"ended: the gate said done", func(f secondPassFacts) bool { return !f.live && f.st.Gate.State == secassess.GateDone }, func(f secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassRecord, f.st.Gate.Why}
	}},
	{"ended: the setting was off", func(f secondPassFacts) bool { return !f.live && f.run.SecondPassMode != secassess.SecondPassModeOn }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassRecord, secassess.SecondPassWhyOff}
	}},
	{"ended: stopped by the developer", func(f secondPassFacts) bool { return !f.live && f.run.EndWhy == secassess.EndStopped }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassRecord, secassess.SecondPassWhyStopped}
	}},
	{"ended: the terminal closed", func(f secondPassFacts) bool { return !f.live }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassRecord, secassess.SecondPassWhyTerminalClosed}
	}},
	{"live: the setting is off", func(f secondPassFacts) bool { return f.run.SecondPassMode != secassess.SecondPassModeOn }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassWait, ""}
	}},
	{"live: the first pass is not written", func(f secondPassFacts) bool { return !f.st.FirstPass }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassWait, ""}
	}},
	{"live: the agent is still working", func(f secondPassFacts) bool { return !f.quiet }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassWait, ""}
	}},
	{"live: nothing left to test", func(f secondPassFacts) bool { return f.st.Gate.State == secassess.GateDone }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassWait, ""}
	}},
	{"live: start", func(f secondPassFacts) bool { return true }, func(secondPassFacts) secondPassDecision {
		return secondPassDecision{secondPassStart, ""}
	}},
}

// decideSecondPass walks the table.
func decideSecondPass(f secondPassFacts) secondPassDecision {
	for _, row := range secondPassAuto {
		if row.Hold(f) {
			return row.Do(f)
		}
	}
	return secondPassDecision{secondPassWait, ""}
}

// secondPassWanted says the pass has a second pass to settle for the run: its
// kind has one, it was launched with the helper on and a mode recorded, and no
// outcome is recorded; an ended run is settled only inside the window.
func secondPassWanted(r Run, now time.Time) bool {
	if !SecondPassKind(r) || !r.IsStarted() || r.Handle == "" || r.SecondPassMode == "" || r.SecondPass != nil {
		return false
	}
	return r.EndedAt.IsZero() || now.Sub(r.EndedAt) <= secondPassEndWindow
}

// reconcileSecondPass settles the second pass of one run: it starts one, records
// why none ran, or waits. It reports whether the run record changed.
func reconcileSecondPass(ctx context.Context, runs *Store, p Ports, id string, now time.Time) bool {
	sp := p.SecondPass
	if sp == nil || sp.Root == nil {
		return false
	}
	secondPassMu.Lock()
	defer secondPassMu.Unlock()
	r, ok := runs.Get(id)
	if !ok || !secondPassWanted(r, now) {
		return false
	}
	live := false
	if r.EndedAt.IsZero() {
		if p.Terminal == nil {
			return false
		}
		live, _, _ = p.Terminal(r.Handle)
	}
	at := now
	if !live && !r.EndedAt.IsZero() {
		at = r.EndedAt
	}
	root := sp.Root(ctx, r)
	st := StandingOf(root, r, at)
	f := secondPassFacts{run: r, st: st, now: now, live: live, quiet: !st.LastWrite.IsZero() && now.Sub(st.LastWrite) >= secassess.SecondPassQuiet}
	d := decideSecondPass(f)
	switch d.Action {
	case secondPassRecord:
		return recordSecondPass(runs, r.ID, notRun(st, d.Why, now))
	case secondPassStart:
		_, err := startSecondPass(ctx, runs, sp, r, st, secassess.SecondPassByObserver, now)
		return err == nil || errors.Is(err, errSecondPassTyping)
	}
	return false
}

// notRun builds the record of a second pass that did not run.
func notRun(st SecondPassStanding, why string, now time.Time) *secassess.SecondPass {
	return &secassess.SecondPass{
		State: secassess.SecondPassNotRun, Why: why, At: now.UTC(), Categories: st.Gate.Thin,
		RequestsLeft: st.Gate.RequestsLeft, RequestsUsed: st.Gate.RequestsUsed, MinutesLeft: st.Gate.MinutesLeft,
	}
}

// recordSecondPass stores an outcome when none is recorded yet.
func recordSecondPass(runs *Store, id string, rec *secassess.SecondPass) bool {
	_, found, err := runs.Mutate(id, func(cur *Run) error {
		if cur.SecondPass != nil {
			return errEndingRecorded
		}
		cur.SecondPass = rec
		return nil
	})
	return found && err == nil
}

// errSecondPassTyping marks a start whose outcome (could_not_type) was recorded.
var errSecondPassTyping = errors.New("secassesssvc: the terminal could not be typed into")

// SecondPassStart is what a start returns: whether the task was typed and, when
// it could not be, the task itself so the developer can paste it.
type SecondPassStart struct {
	Started bool
	Prompt  string
	Record  secassess.SecondPass
}

// startSecondPass claims the second pass on the run (so a second caller cannot
// type it again), builds the task, types it and records the outcome. The claim
// is written before the typing, so two callers never both type; a typing that
// fails rewrites the record as not run with the reason.
func startSecondPass(ctx context.Context, runs *Store, sp *SecondPassPorts, r Run, st SecondPassStanding, by string, now time.Time) (SecondPassStart, error) {
	if sp == nil || sp.Send == nil {
		return SecondPassStart{}, ErrSecondPassNoPorts
	}
	rec := &secassess.SecondPass{
		State: secassess.SecondPassRan, At: now.UTC(), By: by, Categories: st.Gate.Thin,
		RequestsLeft: st.Gate.RequestsLeft, RequestsUsed: st.Gate.RequestsUsed, MinutesLeft: st.Gate.MinutesLeft,
	}
	claimed := false
	_, found, err := runs.Mutate(r.ID, func(cur *Run) error {
		if cur.SecondPass != nil && cur.SecondPass.State == secassess.SecondPassRan {
			return ErrSecondPassAlreadyRan
		}
		if !cur.EndedAt.IsZero() {
			return ErrSecondPassNotLive
		}
		cur.SecondPass = rec
		claimed = true
		return nil
	})
	if err != nil {
		return SecondPassStart{}, err
	}
	if !found || !claimed {
		return SecondPassStart{}, ErrSecondPassNotLive
	}
	deadline := time.Time{}
	if r.TimeBoxMinutes > 0 && !r.ConfirmedAt.IsZero() {
		deadline = r.ConfirmedAt.Add(time.Duration(r.TimeBoxMinutes) * time.Minute)
	}
	prompt := secassess.SecondPassPrompt(secassess.SecondPassInput{RunID: r.ID, Gate: st.Gate, Claims: st.Claims, Deadline: deadline})
	serr := WriteSecondPassTask(sp.Root(ctx, r), r.ID, prompt)
	if serr == nil {
		serr = sp.Send(r.Handle, secassess.SecondPassTypedLine(r.ID))
	}
	if serr != nil {
		failed := notRun(st, secassess.SecondPassWhyCouldNotType, now)
		_, _, _ = runs.Mutate(r.ID, func(cur *Run) error {
			cur.SecondPass = failed
			return nil
		})
		return SecondPassStart{Prompt: prompt, Record: *failed}, errSecondPassTyping
	}
	return SecondPassStart{Started: true, Record: *rec}, nil
}

// StartSecondPass is the developer's "Run a second pass": the same start the
// daemon makes, asked for from the run page. It needs the run's terminal open
// (p.Terminal), the first pass written, and something left to test; it does not
// need the setting on or the agent to have been quiet (the developer decides).
// A start whose typing failed returns the task so it can be pasted, with
// errSecondPassTyping wrapped as ErrSecondPassCouldNotType.
func StartSecondPass(ctx context.Context, runs *Store, p Ports, id string) (SecondPassStart, error) {
	secondPassMu.Lock()
	defer secondPassMu.Unlock()
	sp := p.SecondPass
	if sp == nil || sp.Root == nil || sp.Send == nil {
		return SecondPassStart{}, ErrSecondPassNoPorts
	}
	r, ok := runs.Get(id)
	if !ok {
		return SecondPassStart{}, ErrUnknownRun
	}
	if !SecondPassKind(r) {
		return SecondPassStart{}, ErrSecondPassUnsupported
	}
	if !r.IsStarted() || r.Handle == "" || !r.EndedAt.IsZero() || p.Terminal == nil {
		return SecondPassStart{}, ErrSecondPassNotLive
	}
	if live, _, _ := p.Terminal(r.Handle); !live {
		return SecondPassStart{}, ErrSecondPassNotLive
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	st := StandingOf(sp.Root(ctx, r), r, now)
	switch {
	case !st.FirstPass:
		return SecondPassStart{}, ErrSecondPassNoFirstPass
	case st.Gate.State == secassess.GateDone:
		return SecondPassStart{Record: secassess.SecondPass{State: secassess.SecondPassNotRun, Why: st.Gate.Why}}, ErrSecondPassNotNeeded
	}
	out, err := startSecondPass(ctx, runs, sp, r, st, secassess.SecondPassByDeveloper, now)
	if errors.Is(err, errSecondPassTyping) {
		return out, ErrSecondPassCouldNotType
	}
	return out, err
}

// ErrUnknownRun and ErrSecondPassCouldNotType are the remaining codes.
var (
	ErrUnknownRun             = errors.New("secassesssvc: unknown run")
	ErrSecondPassCouldNotType = errors.New("secassesssvc: Observer could not type into the terminal")
)

// SecondPassViewFor builds what the run page is told about a run's second pass:
// nil for a run whose kind has none or that was made before it existed. root is
// the run's project folder ("" when it cannot be resolved).
func SecondPassViewFor(root string, r Run, now time.Time) *secassess.SecondPassView {
	if !SecondPassKind(r) || (r.SecondPassMode == "" && r.SecondPass == nil) {
		return nil
	}
	v := &secassess.SecondPassView{Mode: r.SecondPassMode, Record: r.SecondPass, RequestsLeft: -1, MinutesLeft: -1}
	live := r.IsStarted() && r.Handle != "" && r.EndedAt.IsZero()
	if live && (r.SecondPass == nil || r.SecondPass.State != secassess.SecondPassRan) {
		st := StandingOf(root, r, now)
		v.Thin, v.RequestsLeft, v.MinutesLeft, v.Bar = st.Gate.Thin, st.Gate.RequestsLeft, st.Gate.MinutesLeft, st.Gate.Bar
		switch {
		case root == "":
			v.WhyNot = "Observer cannot read this run's project folder, so it cannot say what is left to test."
		case !st.FirstPass:
			v.WhyNot = "The agent has not written its report and assessment file yet, so there is no first pass to continue."
		case st.Gate.State == secassess.GateDone:
			v.WhyNot = "A second pass is not possible now: " + secassess.GateWhyWords[st.Gate.Why] + "."
		default:
			v.CanStart = true
		}
		if st.Gate.Why == secassess.GateWhyNoLog && r.SecondPass == nil {
			// A run with no request log can say nothing about what is left: the
			// page says so instead of promising a pass that cannot start.
			v.Words = secassess.SecondPassWords(secassess.SecondPassView{Mode: r.SecondPassMode, Record: &secassess.SecondPass{State: secassess.SecondPassNotRun, Why: secassess.GateWhyNoLog}}, live)
			return v
		}
	}
	v.Words = secassess.SecondPassWords(*v, live)
	return v
}

// CheckGate is the gate a pen test's self-check prints: the same evaluation the
// daemon makes (secassess.EvaluateGate), from what the run folder holds and the
// assessment file the check was handed (data). It opens no database and reads
// only through the confined reader. ok is false when the folder has no gate
// block (a run of another kind, a pen test made before pt.9, or one launched
// without the request helper): the check then says nothing about completeness.
// The numbers come from files the agent could edit, so they advise the agent's
// own check and never decide anything Observer stores or acts on.
func CheckGate(projectRoot, runID string, data []byte, now time.Time) (secassess.GateResult, bool) {
	budget, gate, ok := ReadProbeBudget(projectRoot, runID)
	if !ok || !gate.Valid() {
		return secassess.GateResult{}, false
	}
	in := secassess.GateInput{
		Categories: gate.Categories, Claims: secassess.ReadGateClaims(data), Budget: budget, TimeBoxMinutes: gate.TimeBoxMinutes, Now: now,
	}
	if t, err := time.Parse(time.RFC3339, gate.StartedAt); err == nil {
		in.StartedAt = t
	}
	p := secassess.ResultPaths(runID)
	log, err := ReadResult(projectRoot, p.ProbeLog, secassess.MaxProbeLogBytes)
	switch {
	case err == nil:
		in.Log, in.LogOK = secassess.ParseProbeLog(log), true
	case errors.Is(err, ErrAbsent):
		// The helper creates its log with the first request: no file is no requests.
		in.LogOK = true
	}
	return secassess.EvaluateGate(in), true
}

// ErrSecondPassWrite is returned when the task file could not be written.
var ErrSecondPassWrite = errors.New("secassesssvc: the second pass task could not be written")

// WriteSecondPassTask writes the second pass's task into the run folder
// (secassess.SecondPassFile) with the same confined writer the request helper's
// files use: os.Root, mode 0600, the run folder must already exist. An earlier
// task file (a second attempt) is replaced.
func WriteSecondPassTask(projectRoot, runID, text string) error {
	p := secassess.ResultPaths(runID)
	if p.Dir == "" || projectRoot == "" || text == "" {
		return ErrSecondPassWrite
	}
	rel := p.Dir + "/" + secassess.SecondPassFile
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return fmt.Errorf("secassesssvc.WriteSecondPassTask: %w", errors.Join(ErrSecondPassWrite, err))
	}
	defer func() { _ = root.Close() }()
	if fi, serr := root.Stat(p.Dir); serr != nil || !fi.IsDir() {
		return fmt.Errorf("secassesssvc.WriteSecondPassTask: the run folder is not there: %w", ErrSecondPassWrite)
	}
	if fi, lerr := root.Lstat(rel); lerr == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("secassesssvc.WriteSecondPassTask: %w", ErrSecondPassWrite)
		}
		if rerr := root.Remove(rel); rerr != nil {
			return fmt.Errorf("secassesssvc.WriteSecondPassTask: %w", errors.Join(ErrSecondPassWrite, rerr))
		}
	}
	fh, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("secassesssvc.WriteSecondPassTask: %w", errors.Join(ErrSecondPassWrite, err))
	}
	_, werr := fh.WriteString(text + "\n")
	if cerr := fh.Close(); werr != nil || cerr != nil {
		return fmt.Errorf("secassesssvc.WriteSecondPassTask: %w", errors.Join(ErrSecondPassWrite, werr, cerr))
	}
	return nil
}
