//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessclose"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_close.go is the dashboard half of "Not reproduced by one
// replay" (lane A6):
//
//	POST /api/security/assessments/close {run, finding}   close the finding's row
//
// and the per-finding close state the model answer carries (Closes). A person
// who fixed a flaw and ran a replay clicks the button; the finding's stored row
// in findings moves from open to not_reproduced, with the closed event naming
// the replay's id, run and time and who sent the request. It is never
// fixed_verified and the page never says the flaw is fixed: one replay, one
// fresh copy, the attack did not work.
//
// Three rules hold the route. The conditions (secassess.DecideClose) are read
// again on the server from Observer's own records on every close, never from
// the request. Who may send it is the rule the product already uses to confirm
// a held launch (agentlaunch.MayConfirm, reached through dashapi.Options.MayConfirm):
// a request the daemon traced to an agent's process, or to one inside a box, is
// refused before the body is read (and R-165 denies the shell command that
// would send it); everything else is allowed, including a sender the daemon
// could not place, because the owner's browser under WSL2 reaches the daemon
// through a relay and is often unidentified (ledger LAUNCH-2, SECCLOSE-1). The
// event records which of the two it saw. And the route changes the status of one
// row and writes one event: nothing on the organization wire is added (status and
// closed_at already travel), and no audit row is written.
//
// An API access test's finding has no replay (Observer sent its requests itself),
// so the same route closes it on the other basis of the one close table: a newer
// API access test of the same file and address, finished after the finding was
// last seen, whose check on the same operation came out clear with every account
// and record id it needs (secassess.CloseBasisRerun). The status, the person-only
// rule and the "never fixed" reading are the same.

// securityAssessCloseBodyMax bounds the close request (a run id and a finding id).
const securityAssessCloseBodyMax = 4 << 10

// The codes of the refusals of a close or a reopen by a sender the rule refuses.
const (
	// codeCloseAgent is the refusal of a close an agent asked for.
	codeCloseAgent = "agent_cannot_close"
	// codeCallerRefused is the refusal of a close or a reopen by a sender that
	// is not an agent but that the confirm rule still refuses (a caller inside a
	// box).
	codeCallerRefused = "caller_refused"
	// codeCallerCheckOff is the refusal of a dashboard that has no confirm rule
	// because terminals are off here (the check on who sent a request lives with
	// them): a setting turns it on.
	codeCallerCheckOff = "caller_check_off"
	// codeCallerCheckUnbuilt is the same refusal where nothing here can turn the
	// check on: the build has no terminals, or the machine has no terminal
	// backend.
	codeCallerCheckUnbuilt = "caller_check_unbuilt"
)

// personOnlyVerb is what a person-only route says about itself: the word for
// the act, and the code and words of the agent refusal.
type personOnlyVerb struct {
	verb                string
	agentCode, agentMsg string
}

// closeVerb and reopenVerb are the two person-only routes of the module.
var (
	closeVerb = personOnlyVerb{
		verb: "close", agentCode: codeCloseAgent,
		agentMsg: "A process an AI agent started cannot close a finding. Closing one is a person's reading of a replay: open the finding in the dashboard and click the button there.",
	}
	reopenVerb = personOnlyVerb{
		verb: "reopen", agentCode: codeReopenAgent,
		agentMsg: "A process an AI agent started cannot reopen a finding. Open the finding in the dashboard and click the button there.",
	}
)

// senderWords is what a finding says about who sent a close or a reopen, as the
// daemon saw it. A sender it could not place is said plainly. An empty or
// unknown value (an event written before the sender was recorded) says nothing.
func senderWords(by string) string {
	switch by {
	case store.SecSenderPerson:
		return "from the dashboard"
	case store.SecSenderUnknown:
		return "from the dashboard; Observer could not tell which program sent it"
	}
	return ""
}

// callerRefusedWords is the sentence for a sender the rule refused that is not
// an agent: a program inside a box. The rule's own lines talk about confirming
// a launch, so they are not repeated here.
func callerRefusedWords(v personOnlyVerb) string {
	return "Observer did not " + v.verb + " the finding: the check on who may " + v.verb + " it refused this sender (it came from a program inside a box). " +
		"Click the button in this dashboard, in your own browser window, not from a terminal, a script or a program running inside a box."
}

// callerCheckOffRow is why a dashboard has no confirm rule to ask, in the words
// a person reads, and which of the two codes it answers with.
type callerCheckOffRow struct {
	code, why string
}

// callerCheckOffRows is one row per reason the process reported for having no
// terminals (dashapi.Options.LaunchOff): the check on who sent a request lives
// with them (dashboardMayConfirm), so a dashboard without them cannot make it.
// A cause a setting fixes names the setting; a build or machine that has no
// terminals says nothing here can change it. The words name no command, flag
// or config key.
var callerCheckOffRows = map[dashapi.LaunchOff]callerCheckOffRow{
	dashapi.LaunchOffSwitch:    {codeCallerCheckOff, "terminals are off on this machine, and the check on who sent a request goes with them. Turn on dashboard launch or session attach in Settings > Session attach (More settings); it takes effect after a restart"},
	dashapi.LaunchOffComponent: {codeCallerCheckOff, "the Terminals component, which holds that check, is off on this machine. Turn it on in Settings > Components"},
	dashapi.LaunchOffNotBuilt:  {codeCallerCheckUnbuilt, "this build of Observer does not include terminals, which hold that check. Nothing in this dashboard changes that"},
	dashapi.LaunchOffNoPTY:     {codeCallerCheckUnbuilt, "this machine has no terminal backend, so there is no check on who sent a request. Nothing in this dashboard changes that"},
}

// callerCheckOffUnknown is the row of a process that did not say why.
var callerCheckOffUnknown = callerCheckOffRow{codeCallerCheckOff, "this dashboard runs without the terminals that hold that check. Turn them on in Settings > Session attach (More settings), and check that the Terminals component is on in Settings > Components; it takes effect after a restart"}

// callerCheckOffWords is the code and the sentence of the refusal of a close or
// a reopen by a dashboard that has no confirm rule to ask.
func callerCheckOffWords(v personOnlyVerb, off dashapi.LaunchOff) (code, words string) {
	row, ok := callerCheckOffRows[off]
	if !ok {
		row = callerCheckOffUnknown
	}
	return row.code, "Observer did not " + v.verb + " the finding: this dashboard cannot check who sent the request, because " + row.why + "."
}

// passSender decides whether the request may close or reopen, with the rule a
// held launch's confirm uses (dashapi.Options.MayConfirm), made before the body
// is read. It answers the request with its refusal and reports false when the
// rule refuses: an agent with the verb's own code, anything else the rule
// refuses with codeCallerRefused and plain words, and a dashboard with no
// rule (terminals off, or not built) refuses everyone but says why, with the
// code callerCheckOffWords gives. When it passes it returns the sender to record:
// human_dashboard for a caller the daemon traced to a process that is not an
// agent's, unknown for one it could not place. The confirm token before it is
// CSRF protection, not proof of who sent the request: any local process can set
// a header and a cookie that match.
func (s *Server) passSender(w http.ResponseWriter, r *http.Request, v personOnlyVerb) (sender string, ok bool) {
	initiator, _ := s.launchOrigin(r)
	allowed := false
	if s.opts.MayConfirm != nil {
		allowed, _, _ = s.opts.MayConfirm(initiator)
	}
	switch {
	case allowed && initiator == dashapi.InitiatorHumanDashboard:
		return store.SecSenderPerson, true
	case allowed:
		return store.SecSenderUnknown, true
	case initiator == dashapi.InitiatorAgent:
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": v.agentMsg, "code": v.agentCode})
	case s.opts.MayConfirm == nil:
		code, words := callerCheckOffWords(v, s.opts.LaunchOff)
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": words, "code": code})
	default:
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": callerRefusedWords(v), "code": codeCallerRefused})
	}
	return "", false
}

type securityAssessCloseBody struct {
	Run     string `json:"run"`
	Finding string `json:"finding"`
}

// securityAssessReplayCloseJS is the replay a closed or reopened row names.
type securityAssessReplayCloseJS struct {
	// Replay and ReplayAt name the replay a close of an agent's pen test rests on;
	// Newer and NewerAt the newer API access test a close of an API access test's
	// finding rests on (one pair is set, never both). Run is the run that found it.
	Replay   string `json:"replay,omitempty"`
	Run      string `json:"run"`
	ReplayAt string `json:"replay_at,omitempty"`
	Newer    string `json:"newer,omitempty"`
	NewerAt  string `json:"newer_at,omitempty"`
	At       string `json:"at,omitempty"`
	// By is who sent the close or the reopen as the daemon saw it
	// (human_dashboard, unknown), and ByWords the sentence for it; both are
	// empty on an event written before the sender was recorded.
	By      string `json:"by,omitempty"`
	ByWords string `json:"by_words,omitempty"`
}

// securityAssessCloseJS is one finding's close state: whether the button is
// offered and, when it is not, the plain sentence that says which condition is
// missing; what a close would rest on; and how the finding's row stands.
type securityAssessCloseJS struct {
	Finding string `json:"finding"`
	// Offered says the button is shown. Code and Words are the refusal when it
	// is not: a code of secassess's close table and its sentence.
	Offered bool   `json:"offered"`
	Code    string `json:"code,omitempty"`
	Words   string `json:"words,omitempty"`
	// Basis is "rerun" when the close rests on a newer API access test, "" when
	// it rests on a replay.
	Basis string `json:"basis,omitempty"`
	// Replay and ReplayAt name the replay a close would rest on, when offered;
	// Newer and NewerAt the newer test, for the other basis.
	Replay   string `json:"replay,omitempty"`
	ReplayAt string `json:"replay_at,omitempty"`
	Newer    string `json:"newer,omitempty"`
	NewerAt  string `json:"newer_at,omitempty"`
	// Status is the status of the finding's row in findings ("" when it has
	// none).
	Status string `json:"status,omitempty"`
	// Closed is set when a replay closed the row and it is closed still;
	// CameBack when the row was reopened by a later test after a replay closed
	// it. Each has its own sentence in Notice.
	Closed   *securityAssessReplayCloseJS `json:"closed,omitempty"`
	CameBack *securityAssessReplayCloseJS `json:"came_back,omitempty"`
	// Reopened is set when a person reopened a row a replay had closed, and it
	// is open still; its By says who sent the reopen as the daemon saw it.
	Reopened *securityAssessReplayCloseJS `json:"reopened,omitempty"`
	Notice   string                       `json:"notice,omitempty"`
}

// closeRef is what a closed or reopened event names: a replay (rerun false) or a
// newer API access test (rerun true), the run the finding was found in, a time,
// and who sent the close.
type closeRef struct {
	rerun bool
	// id is the replay's id, or the newer test's run id; run is the run that
	// found the finding; at is the replay's start or the newer test's end time.
	id, run, at, by string
}

// parseCloseRef reads a closed or reopened event's detail, for either basis.
func parseCloseRef(detail string) (closeRef, bool) {
	if c, ok := store.ParseSecClosedByReplay(detail); ok {
		return closeRef{id: c.Replay, run: c.Run, at: c.At, by: c.By}, true
	}
	if c, ok := store.ParseSecClosedByRerun(detail); ok {
		return closeRef{rerun: true, id: c.Run, run: c.Of, at: c.At, by: c.By}, true
	}
	return closeRef{}, false
}

// The three sentences of a row a replay or a newer test closed, of one that
// came back, and of one a person reopened.
func closedNotice(c closeRef) string {
	if c.rerun {
		n := "Closed as not reproduced by a newer test (run " + c.id + " of the same file and address, ended " + c.at + ")"
		if w := senderWords(c.by); w != "" {
			n += ", " + w
		}
		return n + ". That says the checks of that run did not find it. It is one run's reading, not a statement that the flaw is gone."
	}
	n := "Closed as not reproduced by one replay (replay " + c.id + " of run " + c.run + ", started " + c.at + ")"
	if w := senderWords(c.by); w != "" {
		n += ", " + w
	}
	return n + ". That says the attack did not work once, in one fresh copy of the app. It is one replay's reading, not a statement that the flaw is gone."
}

// reopenedNotice is the sentence for a row a person reopened from the
// dashboard after a replay or a newer test closed it.
func reopenedNotice(c closeRef, by string) string {
	n := "Reopened"
	if w := senderWords(by); w != "" {
		n += " " + w
	}
	if c.rerun {
		return n + ". A newer test had closed it as not reproduced; it is open again."
	}
	return n + ". A replay had closed it as not reproduced; it is open again."
}

// shortRunID is a run or replay id as a line of history shows it: the first
// eight characters and an ellipsis (the stored value keeps the whole id).
func shortRunID(id string) string {
	if r := []rune(id); len(r) > 8 {
		return string(r[:8]) + "…"
	}
	return id
}

// findingEventWords is one event of a finding's history (the Findings drawer's
// History list) in plain words, or "" when the event's detail is already words
// (the screen then shows the stored detail as it always did). It reads the
// stored detail with the same parser the result view uses (parseCloseRef,
// store.ParseSecReopenedBy) and changes only what is shown, never the value the
// store matches on.
func findingEventWords(kind, detail string) string {
	switch kind {
	case store.SecEventClosed:
		c, ok := parseCloseRef(detail)
		if !ok {
			return ""
		}
		if c.rerun {
			return "a newer API access test did not find it (run " + shortRunID(c.id) + ")"
		}
		return "one replay did not reproduce it (replay " + shortRunID(c.id) + ")"
	case store.SecEventReopened:
		if _, ok := parseCloseRef(detail); ok {
			return "found again by a later test"
		}
		if by, ok := store.ParseSecReopenedBy(detail); ok {
			return senderWords(by)
		}
	}
	return ""
}

func cameBackNotice(c closeRef) string {
	if c.rerun {
		return "Came back after a newer test closed it (run " + c.id + ", ended " + c.at + "): a later test found it again, so it is open again."
	}
	return "Came back after a replay closed it (replay " + c.id + " of run " + c.run + ", started " + c.at + "): a later test found it again, so it is open again."
}

// securityAssessCloseEnv is what the close state of one run's findings reads,
// gathered once.
type securityAssessCloseEnv struct {
	run   secassesssvc.Run
	model secassesssvc.ModelRecord
	// places maps a finding id to where its result is recorded in findings.
	places map[string]secassessclose.Place
	probes []secassess.ProbeRecord
	views  []secassess.ReplayView
	runRef *secassess.ReplayRefusal
	st     *store.Store
	// rerun is set for an API access test's run: the close rests on a newer test
	// of the same file and address, not on a replay.
	rerun *securityAssessRerunEnv
}

// securityAssessRerunEnv is what a close from a newer API access test reads
// besides the run itself: the run as a source and the finished tests of the
// project.
type securityAssessRerunEnv struct {
	self    secassesssvc.RerunSource
	sources []secassesssvc.RerunSource
}

// closeEnv gathers the run's records. ok is false for a run with no stored
// penetration test result: such a run has nothing to close from.
func (s *Server) securityAssessCloseEnv(run secassesssvc.Run, side *secassesssvc.SideData) (securityAssessCloseEnv, bool) {
	if run.Contract != string(secassess.ContractPentest) || s.db() == nil {
		return securityAssessCloseEnv{}, false
	}
	rec, ok := secassesssvc.ReadModel(side, run.ID)
	if !ok || rec.Result.PT == nil || rec.Truncated {
		return securityAssessCloseEnv{}, false
	}
	e := securityAssessCloseEnv{run: run, model: rec, runRef: secassesssvc.ReplayRunEligible(run), st: store.New(s.db()), views: secassesssvc.ReadReplays(side, run.ID)}
	if p, ok := secassesssvc.ReadProbes(side, run.ID); ok {
		e.probes = p.Probes
	}
	if run.IsAPITest() {
		// An API access test sent its own requests, so there is nothing to replay;
		// what closes its findings is a newer test (the other basis of the table).
		e.runRef = nil
		if self, ok := secassesssvc.RerunSourceOf(side, run); ok {
			e.rerun = &securityAssessRerunEnv{self: self, sources: secassesssvc.RerunSources(secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).All(), side, run.ProjectRootHash)}
		} else {
			// The run is not finished or its results cannot be read: the close
			// table says it has no way to tell which check found the finding.
			e.rerun = &securityAssessRerunEnv{}
		}
	}
	e.places = securityAssessImportedPlaces(run, rec)
	return e, true
}

// securityAssessImportedPlaces re-derives the run's findings with the settings
// its import ran under and returns where each result was recorded in findings
// (its local key, rule id, file and line). A run whose findings were not
// imported, or whose import record does not say how, has none: its findings are
// not tracked.
func securityAssessImportedPlaces(run secassesssvc.Run, rec secassesssvc.ModelRecord) map[string]secassessclose.Place {
	imp := run.Import
	if imp == nil || imp.Outcome != string(secassess.ImportDone) || imp.Derived == nil {
		return nil
	}
	k, ok := secassess.KindByID(run.Kind)
	if !ok {
		return nil
	}
	d := secassess.DeriveSARIF(rec.Result, secassess.DeriveOptions{
		Tag: k.Tag, RunID: run.ID, MinBand: secassess.Band(imp.Derived.MinBand), Cap: imp.Derived.Cap, Dedup: imp.Derived.Dedup, LLMEdition: run.LLMEdition(), Maker: k.Maker(),
	})
	return secassessclose.PlacesBySource(run.ProjectRootHash, d.Results)
}

// facts reads everything the close of one finding rests on.
func (e securityAssessCloseEnv) facts(ctx context.Context, finding string) (secassess.CloseFacts, store.SecFindingState, error) {
	f := secassess.CloseFacts{RunRefusal: e.runRef, Audit: secassess.AuditVerdict(e.run.Audit), Latest: secassess.LatestReplay(e.views, finding)}
	if e.rerun != nil {
		f.Basis = secassess.CloseBasisRerun
	} else if _, ref := secassess.PlanReplay(e.model.Result.PT, e.probes, finding); ref != nil && ref.Code == secassess.ReplayHiddenCredential {
		f.HiddenCredential = true
	}
	var state store.SecFindingState
	if p, ok := e.places[finding]; ok {
		// The row the import made holds the result's own key. A result the import
		// matched to an existing row by its second identity (the code moved) kept
		// that row's key, and the row now stands where the result reported it.
		st, found, err := e.st.SecFindingByLocalKey(ctx, e.run.ProjectRootHash, p.Key)
		if err == nil && !found {
			st, found, err = e.st.SecFindingByPlace(ctx, e.run.ProjectRootHash, p.RuleID, p.Path, p.Line)
		}
		if err != nil {
			return f, state, err
		}
		if found {
			f.Tracked, f.Status, state = true, st.Status, st
			f.ReplayAfterSighting = replayAfterSighting(f.Latest, st)
			if e.rerun != nil {
				// The later of the last sighting and the last reopening: a newer
				// test must have ended after both.
				since := st.LastSeen
				if st.LastReopened.At.After(since) {
					since = st.LastReopened.At
				}
				r := secassesssvc.RerunFactsFor(finding, e.rerun.self, e.rerun.sources, since)
				f.Rerun = &r
			}
		}
	}
	return f, state, nil
}

// replayAfterSighting reports whether the replay started after the last time a
// test found the finding again (the row's last_seen) and after the last time
// the row was reopened. A replay that started before either predates the
// finding coming back, so it says nothing about the code now. A replay whose
// start cannot be read is not later than anything; a row with no such time has
// nothing for the replay to predate.
func replayAfterSighting(replay *secassess.ReplayView, row store.SecFindingState) bool {
	if replay == nil {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, replay.StartedAt)
	if err != nil {
		return false
	}
	for _, seen := range []time.Time{row.LastSeen, row.LastReopened.At} {
		if !seen.IsZero() && !at.After(seen) {
			return false
		}
	}
	return true
}

// state is one finding's answer: the decision and how its row stands.
func (e securityAssessCloseEnv) state(ctx context.Context, finding string, redact func(string) string) (securityAssessCloseJS, store.SecFindingState, secassess.CloseFacts, error) {
	f, row, err := e.facts(ctx, finding)
	if err != nil {
		return securityAssessCloseJS{}, row, f, err
	}
	dec := secassess.DecideClose(f)
	out := securityAssessCloseJS{Finding: finding, Offered: dec.Allowed, Code: dec.Code, Words: dec.Words, Status: row.Status}
	if f.Basis == secassess.CloseBasisRerun {
		out.Basis = string(secassess.CloseBasisRerun)
		if f.Rerun != nil && f.Rerun.Newer {
			// Which newer test the answer is about, whether or not it is offered.
			out.Newer, out.NewerAt = f.Rerun.Run, f.Rerun.EndedAt
		}
	} else if dec.Allowed {
		out.Replay, out.ReplayAt = f.Latest.ID, f.Latest.StartedAt
	}
	if f.Tracked {
		stamp := func(c closeRef, at time.Time) *securityAssessReplayCloseJS {
			j := &securityAssessReplayCloseJS{Run: c.run, By: c.by, ByWords: senderWords(c.by)}
			if c.rerun {
				j.Newer, j.NewerAt = c.id, c.at
			} else {
				j.Replay, j.ReplayAt = c.id, c.at
			}
			if !at.IsZero() {
				j.At = at.UTC().Format(time.RFC3339)
			}
			return j
		}
		if c, ok := parseCloseRef(row.LastClosed.Detail); ok && row.Status == "not_reproduced" {
			out.Closed, out.Notice = stamp(c, row.LastClosed.At), closedNotice(c)
			// The notice says it; a row that is closed has no condition missing.
			out.Code, out.Words = "", ""
		}
		reopenedLater := row.Status == "open" && !row.LastReopened.At.Before(row.LastClosed.At)
		if c, ok := parseCloseRef(row.LastReopened.Detail); ok && reopenedLater {
			// A later test reopened it; the sender on the event is the one of the
			// close it undoes, not of this return.
			c.by = ""
			out.CameBack, out.Notice = stamp(c, row.LastReopened.At), cameBackNotice(c)
		}
		if by, ok := store.ParseSecReopenedBy(row.LastReopened.Detail); ok && reopenedLater {
			// A person's reopen. Its replay or newer test is the one the closed
			// event named.
			c, _ := parseCloseRef(row.LastClosed.Detail)
			c.by = by
			out.Reopened, out.Notice = stamp(c, row.LastReopened.At), reopenedNotice(c, by)
		}
	}
	if redact != nil {
		out.Words = redact(out.Words)
	}
	return out, row, f, nil
}

// attachCloses adds each finding's close state to the model answer of a pen
// test run.
func (s *Server) attachCloses(ctx context.Context, m *securityAssessModelJS, run secassesssvc.Run, side *secassesssvc.SideData, redact func(string) string) {
	e, ok := s.securityAssessCloseEnv(run, side)
	if !ok {
		return
	}
	for _, f := range e.model.Result.PT.Findings {
		st, _, _, err := e.state(ctx, f.ID, redact)
		if err != nil {
			// A store that cannot be read offers nothing and says so.
			st = securityAssessCloseJS{Finding: f.ID, Code: secassess.CloseNotTracked, Words: "Observer could not read the findings store, so no close is offered."}
		}
		m.Closes = append(m.Closes, st)
	}
}

// handleSecurityAssessClose serves /api/security/assessments/close.
func (s *Server) handleSecurityAssessClose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	// Who may close is the held-launch confirm rule. The check comes before the
	// body is read: the launch origin is the daemon's own resolution of who is
	// on the other end of the connection, and a close is a person's reading of a
	// replay.
	sender, ok := s.passSender(w, r, closeVerb)
	if !ok {
		return
	}
	var body securityAssessCloseBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessCloseBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	finding, ok := replayFindingID(body.Finding)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "name the finding to close by its id", "code": codeReplayBadFinding})
		return
	}
	ctx := r.Context()
	run, _, found, err := s.securityAssessRunRoot(ctx, body.Run)
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	e, ok := s.securityAssessCloseEnv(run, side)
	if !ok {
		words, code := secassess.ReplayWords(secassess.ReplayRunNotReplayable, ""), secassess.CloseRunNotReplayable
		if run.IsAPITest() {
			// The close table's own answer for a test whose record cannot be read.
			d := secassess.DecideClose(secassess.CloseFacts{Basis: secassess.CloseBasisRerun, Tracked: true, Status: "open"})
			words, code = d.Words, d.Code
		} else if ref := secassesssvc.ReplayRunEligible(run); ref != nil {
			words = ref.Words() // an Observer-run job says it sent its own requests
		}
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": words, "code": code})
		return
	}
	redact, _ := securityAssessRedactorOf(s.securityAssessConfig())
	f, row, err := e.facts(ctx, finding)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "the findings store could not be read", "code": "store_unreadable"})
		return
	}
	if dec := secassess.DecideClose(f); !dec.Allowed {
		words := dec.Words
		if redact != nil {
			words = redact(words)
		}
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": words, "code": dec.Code})
		return
	}
	var closed bool
	if f.Basis == secassess.CloseBasisRerun {
		closed, err = e.st.CloseSecFindingByRerun(ctx, row.ID, f.Rerun.Run, run.ID, f.Rerun.EndedAt, sender, time.Now())
	} else {
		closed, err = e.st.CloseSecFindingByReplay(ctx, row.ID, f.Latest.ID, run.ID, f.Latest.StartedAt, sender, time.Now())
	}
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "the finding could not be closed", "code": "store_failed"})
		return
	}
	if !closed {
		// Another click or another surface changed the row between the read
		// and the move; the single-statement check refused it.
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "This finding is no longer open in findings, so nothing was closed.", "code": secassess.CloseNotOpen})
		return
	}
	after, _, _, err := e.state(ctx, finding, redact)
	if err != nil {
		after = securityAssessCloseJS{Finding: finding, Status: "not_reproduced"}
	}
	writeJSON(w, map[string]any{"close": after})
}
