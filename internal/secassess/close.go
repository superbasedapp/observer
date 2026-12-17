package secassess

import "strings"

// Closing a finding after a replay (security gap closure plan, lane A6). A
// person who has fixed a flaw runs a replay, reads the two answers and clicks
// "Not reproduced by one replay". The finding's row in findings then reads
// not_reproduced: a statement about one replay, never that the flaw is fixed.
//
// This file is the pure side: the facts a close rests on, the ordered table of
// conditions that refuse it (one row per reason, the sentence the finding
// shows) and the words of the event the close writes. Nothing here reads the
// store, the disk or the network; the dashboard gathers the facts and acts on
// the decision. The conditions are the brief's and nothing else: the latest
// replay of the finding ran, the attack no longer works, the control request
// still works, the stored request hides no credential, the boundary audit was
// clean and the replay record checks out.

// The basis a close rests on. A finding of an agent's pen test is closed from
// one replay of its stored requests; a finding of an API access test, whose
// requests Observer sent itself (so there is nothing to replay), is closed from a
// newer API access test of the same file and address whose check on the same
// operation came out with no mistake. Both end in the same status
// (not_reproduced), by a person's click, never as fixed: the table below is one
// table and each row names the basis it reads (a row for neither reads both).
type CloseBasis string

// The two bases. The zero value reads as a replay, so every caller that never
// names one is what it was.
const (
	CloseBasisReplay CloseBasis = ""
	CloseBasisRerun  CloseBasis = "rerun"
)

// The states a newer test's check can be in, as the close table reads them. They
// are the API access test's own result states (secassessapi.State*; a test there
// pins the two together), written here because this package never imports the
// package that runs the checks.
const (
	RerunFound         = "found"
	RerunClear         = "clear"
	RerunNotChecked    = "not_checked"
	RerunSkipped       = "skipped"
	RerunNotApplicable = "not_applicable"
)

// RerunFacts is what a close from a newer API access test reads, filled in by
// the caller from Observer's own records. Its zero value refuses: nothing is
// known, so nothing is offered.
type RerunFacts struct {
	// Known says the run that found the finding kept which operation and check
	// found it (its results file names the finding).
	Known bool
	// Newer says a finished test of the same file and address ended after the
	// finding was last seen (and after the row was last reopened); Run and EndedAt
	// name the latest such test.
	Newer        bool
	Run, EndedAt string
	// Missing says that test has no row for the finding's operation and check. When
	// it is false State, Code and Words are that row's own.
	Missing bool
	State   string
	Code    string
	Words   string
	// Lacking names the accounts the check needs that the newer test did not have
	// ("" when it had them all), in words ("account b").
	Lacking string
	// SameRecord says the newer test used the record id for the operation that the
	// test which found the finding used.
	SameRecord bool
}

// The reason codes of a close that is not offered.
const (
	CloseRunNotReplayable = "run_not_replayable"
	CloseNotTracked       = "not_tracked"
	CloseAuditNotClean    = "audit_not_clean"
	CloseNoReplay         = "no_replay"
	CloseRecordTampered   = "record_tampered"
	CloseReplayNotDone    = "replay_not_done"
	CloseReplayStale      = "replay_stale"
	CloseHiddenCredential = "hidden_credential" //nolint:gosec // G101: a reason code, not a credential
	CloseAttackStillWorks = "attack_still_works"
	CloseSetupFailed      = "setup_failed"
	CloseAttackNoAnswer   = "attack_no_answer"
	CloseControlFails     = "control_fails"
	CloseNotOpen          = "not_open"

	// The reasons only a close from a newer test has.
	CloseRerunCheckUnknown  = "rerun_check_unknown"
	CloseRerunNoNewer       = "rerun_no_newer_run"
	CloseRerunCheckMissing  = "rerun_check_missing"
	CloseRerunNeedsAccount  = "rerun_needs_account"
	CloseRerunRecordChanged = "rerun_record_changed"
	CloseRerunFound         = "rerun_found"
	CloseRerunNotChecked    = "rerun_not_checked"
	CloseRerunSkipped       = "rerun_skipped"
	CloseRerunNotApplicable = "rerun_not_applicable"
	CloseRerunNotClear      = "rerun_not_clear"
)

// SetupNotShownWords is the sentence for a replay that sent setup steps and does
// not show that each answered the way the stored log copy records it. The
// replay's own reading (replayedWords) and the close's refusal share it, so the
// finding never says one thing in two places.
const SetupNotShownWords = "A setup step of this finding did not answer the way it did when the finding was logged, or the replay does not show that it did, so the replay may not have reached the state the attack needs and its answer to the attack says nothing about the weakness."

// CloseFacts is everything the close decision reads. The caller fills it from
// the run, the replay record and the findings store; a field it could not
// read is left at its zero value, which refuses the close (a close is offered
// only on facts that were read, never on facts that were not).
type CloseFacts struct {
	// Basis is what the close rests on (CloseBasisReplay when unset).
	Basis CloseBasis
	// Rerun is the newer test's facts when Basis is CloseBasisRerun; nil reads as
	// nothing known.
	Rerun *RerunFacts
	// RunRefusal is ReplayRunEligible's answer for the run: nil when the run
	// is a finished penetration test an agent was started for.
	RunRefusal *ReplayRefusal
	// Audit is the run's boundary audit verdict (Run.Audit). Only
	// AuditNoChange is clean: a changed folder, a partly done or impossible
	// audit and an audit that was off all refuse the close, so an audit that
	// was not done never reads as clean.
	Audit AuditVerdict
	// Latest is the latest replay of this finding by Observer (LatestReplay),
	// nil when there is none.
	Latest *ReplayView
	// HiddenCredential says the stored request of the finding hides a
	// credential (PlanReplay refuses it with ReplayHiddenCredential). The
	// caller checks it again on the stored copies, whatever the replay said.
	HiddenCredential bool
	// ReplayAfterSighting says the latest replay started after the last time a
	// test found the finding again (the row's last sighting, which a reopen by
	// an import also moves) and after the last time the row was reopened. A
	// replay that started before either says nothing about the code now: the
	// finding was seen again after it. False when either time is unread.
	ReplayAfterSighting bool
	// Tracked says the finding has a stored row in findings (the import's
	// local key, LocalKeyFor, is held by one row).
	Tracked bool
	// Status is that row's status ("" when it is not tracked).
	Status string
}

// CloseDecision is the answer: whether the close is offered, and when it is
// not, the closed code and the plain sentence the finding shows.
type CloseDecision struct {
	Allowed bool   `json:"allowed"`
	Code    string `json:"code,omitempty"`
	Words   string `json:"words,omitempty"`
}

// closeRule is one row of the table: the first row whose test holds refuses.
type closeRule struct {
	// basis is the basis the row reads; the zero value (CloseBasisReplay) reads
	// the replay basis only, and rows both bases read say so with bothBases.
	basis CloseBasis
	code  string
	words func(f CloseFacts) string
	fails func(f CloseFacts) bool
}

// bothBases marks a row both bases read.
const bothBases CloseBasis = "*"

// reads says whether the row is walked for the facts' basis.
func (r closeRule) reads(f CloseFacts) bool { return r.basis == bothBases || r.basis == f.Basis }

// rerun is the newer test's facts, never nil (a nil reads as nothing known).
func (f CloseFacts) rerun() RerunFacts {
	if f.Rerun == nil {
		return RerunFacts{}
	}
	return *f.Rerun
}

func closeWords(s string) func(CloseFacts) string { return func(CloseFacts) string { return s } }

// closeRules is THE table, walked top-down, the first row that fails deciding
// (TestCloseRules: one case per row). A row that borrows a replay reason uses
// the replay table's sentence so the finding never says one thing in two
// places.
var closeRules = []closeRule{
	{
		bothBases, CloseRunNotReplayable, func(f CloseFacts) string { return f.RunRefusal.Words() },
		func(f CloseFacts) bool { return f.RunRefusal != nil },
	},
	{
		bothBases, CloseNotTracked, closeWords("This finding is not tracked in findings, so it cannot be closed here."),
		func(f CloseFacts) bool { return !f.Tracked },
	},
	{
		CloseBasisReplay, CloseHiddenCredential, closeWords("A request of this finding carries a credential or secret that Observer hid when it stored it, so the replay cannot stand for it and the finding cannot be closed from one."),
		func(f CloseFacts) bool { return f.HiddenCredential },
	},
	{CloseBasisReplay, CloseAuditNotClean, func(f CloseFacts) string {
		if f.Audit == AuditChanged {
			return ReplayWords(ReplayAuditNotClean, "")
		}
		return "The run's check for changes outside its own folder did not come back clean (it was off, partly done or could not be done), so the workspace the replay used may not be what the run saw."
	}, func(f CloseFacts) bool { return f.Audit != AuditNoChange }},
	{
		CloseBasisReplay, CloseNoReplay, closeWords("This finding has not been replayed. Replay it, then close it from the replay's answer."),
		func(f CloseFacts) bool { return f.Latest == nil },
	},
	{CloseBasisReplay, CloseRecordTampered, func(f CloseFacts) string {
		w := "The latest replay's record does not match its own hashes, so Observer cannot rely on it."
		if why := f.Latest.Chain.Why; why != "" {
			w += " " + why
		}
		return w
	}, func(f CloseFacts) bool {
		return f.Latest != nil && (f.Latest.State == ReplayStateTampered || !f.Latest.Chain.Intact)
	}},
	{CloseBasisReplay, CloseReplayNotDone, func(f CloseFacts) string {
		w := "The latest replay was not done, so it says nothing about the finding."
		if f.Latest.Words != "" {
			w += " " + f.Latest.Words
		}
		return w
	}, func(f CloseFacts) bool {
		return f.Latest != nil && (f.Latest.State != ReplayStateReplayed || f.Latest.Verdict == nil)
	}},
	{
		CloseBasisReplay, CloseReplayStale, closeWords("A later test found this again after the replay, so the replay no longer shows it is gone. Replay it again."),
		func(f CloseFacts) bool { return !f.ReplayAfterSighting },
	},
	{
		CloseBasisReplay, CloseAttackStillWorks, closeWords("The attack still works: the latest replay's answer to it still shows the finding."),
		func(f CloseFacts) bool { return f.Latest.Verdict.AttackHeld },
	},
	// A replay that sent setup steps (a login, a request that makes the data the
	// attack needs) reached the state the attack needs only when each answered as
	// it did when the finding was logged. A replay that did not shows nothing: the
	// attack failing there may only mean the state was missing. Replays made before
	// the verdict held this read false and are replayed again.
	{
		CloseBasisReplay, CloseSetupFailed, closeWords(SetupNotShownWords + " The replay names the step. A replay starts the app fresh, so a step that needs data the run made fails there: have the app's start command create that data, then replay again."),
		func(f CloseFacts) bool { return f.Latest.SetupCount > 0 && !f.Latest.Verdict.SetupWorks },
	},
	{
		CloseBasisReplay, CloseAttackNoAnswer, closeWords("The app did not answer the attack in the latest replay, or answered with a server error, so the replay cannot tell the app refusing the attack from the app failing."),
		func(f CloseFacts) bool { return !f.Latest.Verdict.AttackAnswered },
	},
	{
		CloseBasisReplay, CloseControlFails, closeWords("The control request did not answer the way it did when the finding was logged, so the attack failing may only mean the app is broken."),
		func(f CloseFacts) bool { return !f.Latest.Verdict.ControlWorks },
	},
	// The rows of a close from a newer test. The first that holds refuses; a later
	// row reads what the earlier ones found there.
	{
		CloseBasisRerun, CloseRerunCheckUnknown, closeWords("The run that found this finding did not keep which operation and check found it, so a newer test cannot be compared with it."),
		func(f CloseFacts) bool { return !f.rerun().Known },
	},
	{
		CloseBasisRerun, CloseRerunNoNewer, closeWords("No newer API access test of the same file and address has finished since this finding was last seen. Run the test again, then close the finding from its result."),
		func(f CloseFacts) bool { return !f.rerun().Newer },
	},
	{
		CloseBasisRerun, CloseRerunCheckMissing, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") has no row for this operation and check, so it says nothing about this finding. The file may no longer list the operation, or the test stopped before it."
		},
		func(f CloseFacts) bool { return f.rerun().Missing },
	},
	{
		CloseBasisRerun, CloseRerunNeedsAccount, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") did not have " + f.rerun().Lacking + ", which this check needs."
		},
		func(f CloseFacts) bool { return f.rerun().Lacking != "" },
	},
	{
		CloseBasisRerun, CloseRerunRecordChanged, closeWords("The newer test used a different record id for this operation than the test that found the finding, so its answer is about another record."),
		func(f CloseFacts) bool { return !f.rerun().SameRecord },
	},
	{
		CloseBasisRerun, CloseRerunFound, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") found this again, so it is still there."
		},
		func(f CloseFacts) bool { return f.rerun().State == RerunFound },
	},
	{
		CloseBasisRerun, CloseRerunNotChecked, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") could not make this check, so it says nothing about the finding. " + f.rerun().Words
		},
		func(f CloseFacts) bool { return f.rerun().State == RerunNotChecked },
	},
	{
		CloseBasisRerun, CloseRerunSkipped, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") skipped this call, so it says nothing about the finding. " + f.rerun().Words
		},
		func(f CloseFacts) bool { return f.rerun().State == RerunSkipped },
	},
	{
		CloseBasisRerun, CloseRerunNotApplicable, func(f CloseFacts) string {
			return "The newer test (run " + f.rerun().Run + ") says this check does not apply to the operation, so it says nothing about the finding. " + f.rerun().Words
		},
		func(f CloseFacts) bool { return f.rerun().State == RerunNotApplicable },
	},
	{
		CloseBasisRerun, CloseRerunNotClear, closeWords("The newer test did not read this check as clear, so it says nothing about the finding."),
		func(f CloseFacts) bool { return f.rerun().State != RerunClear },
	},
	{bothBases, CloseNotOpen, func(f CloseFacts) string {
		by := "a replay"
		if f.Basis == CloseBasisRerun {
			by = "a newer test"
		}
		return "This finding is " + strings.ReplaceAll(f.Status, "_", " ") + " in findings, not open, so there is nothing for " + by + " to close."
	}, func(f CloseFacts) bool { return f.Status != "open" }},
}

// CloseReasonCodes lists the code of every row of the close table, in the order
// the table walks them. The dashboard's table of fixes carries one row for
// each, and a test fails when one is missing.
func CloseReasonCodes() []string {
	out := make([]string, 0, len(closeRules))
	for _, r := range closeRules {
		out = append(out, r.code)
	}
	return out
}

// DecideClose walks closeRules. A decision that allows the close has no code.
// The rows after the first three read Latest and its verdict only once the
// rows above them found both.
func DecideClose(f CloseFacts) CloseDecision {
	for _, r := range closeRules {
		if r.reads(f) && r.fails(f) {
			return CloseDecision{Code: r.code, Words: r.words(f)}
		}
	}
	return CloseDecision{Allowed: true}
}

// LatestReplay is the latest replay of a finding by Observer: the last view
// for the finding in the order the records started (BuildReplayViews), of any
// state, so a replay that failed after a good one is the one the close reads.
func LatestReplay(views []ReplayView, finding string) *ReplayView {
	var out *ReplayView
	for i := range views {
		if views[i].Finding == finding {
			out = &views[i]
		}
	}
	return out
}
