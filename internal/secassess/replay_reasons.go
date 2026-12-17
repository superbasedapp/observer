package secassess

import "strings"

// Replay in a clean box (security gap closure plan, lane A2). A person clicks
// "Replay this finding" on a finding of a finished penetration test. Observer,
// with no agent, starts a clean copy of the app from the same workspace in a
// box, waits until it answers, sends the finding's stored attack request and
// control request itself and keeps a hash-chained record of what came back.
// The finding then shows both answers and whether its indicator held, or a
// plain reason the replay could not be done.
//
// Two things are kept apart everywhere: "not replayed" (the box could not be
// built, the app did not start, the stored request cannot be sent as it was)
// and "replayed, and the attack no longer works" (the app answered and the
// finding's indicator did not hold). Only the second is a statement about the
// finding.
//
// This file is the reasons table: one row per reason a replay is not done, as
// data, with the sentence the finding shows. Every refusal and every failure
// anywhere in the replay path names one of these codes; nothing builds its own
// sentence.

// The reason codes of a replay that was not done.
const (
	ReplayPlatformUnsupported = "platform_unsupported"
	ReplaySandboxUnavailable  = "sandbox_unavailable"
	ReplayRunNotReplayable    = "run_not_replayable"
	ReplayNoModel             = "no_model"
	ReplayUnknownFinding      = "unknown_finding"
	ReplayProjectGone         = "project_gone"
	ReplayNoStart             = "no_start"
	ReplayAuditNotClean       = "audit_not_clean"
	ReplayHelperChanged       = "helper_changed"
	ReplayLogUnavailable      = "log_unavailable"
	ReplayLogChanged          = "log_changed"
	ReplayNoLog               = "no_log"
	ReplayNoRequest           = "no_request"
	ReplayNoControl           = "no_control"
	ReplayControlIncomplete   = "control_incomplete"
	ReplayNoCondition         = "no_condition"
	ReplayHiddenCredential    = "hidden_credential" //nolint:gosec // G101: a reason code, not a credential
	ReplayWorkspaceTooLarge   = "workspace_too_large"
	ReplayNeedsService        = "needs_service"
	ReplayPrepareFailed       = "prepare_failed"
	ReplayAppExited           = "app_exited"
	ReplayAppNoAnswer         = "app_no_answer"
	ReplayBoxFailed           = "box_failed"
	ReplaySendFailed          = "send_failed"
	ReplayAlreadyRunning      = "already_running"
	ReplayRecordFailed        = "record_failed"
	ReplayStopped             = "stopped"
)

// ReplayReason is one row of the reasons table.
type ReplayReason struct {
	// Code is the closed word the record and the web client use.
	Code string
	// Words is the plain sentence the finding shows. A row's detail (the app's
	// first error line, the service a start plan names) follows it, written by
	// the code that knows it and never longer than MaxReplayDetail.
	Words string
	// Before says the replay was refused before any box was started: nothing
	// was run. A row that is not Before names something that went wrong while
	// the box ran.
	Before bool
}

// MaxReplayDetail bounds the detail text that follows a reason's sentence.
const MaxReplayDetail = 240

// ReplayReasons is THE table: one row per reason, in the order a replay meets
// them. TestReplayReasonsTable pins that every code above has exactly one row,
// that each sentence is plain (no em dash, none of the words the module never
// uses for a finding) and that every row is reachable from a test case.
var ReplayReasons = []ReplayReason{
	{ReplayPlatformUnsupported, "A fresh box needs Linux or WSL2, and this machine is neither, so nothing was replayed.", true},
	{ReplaySandboxUnavailable, "This machine cannot start a fresh box: bubblewrap is missing, too old, or not allowed to make a private network, so nothing was replayed.", true},
	{ReplayAlreadyRunning, "A replay of this run is already running. Wait for it to finish.", true},
	{ReplayRunNotReplayable, "Only a finished penetration test with a checked result can be replayed, and this run is not one.", true},
	{ReplayNoModel, "Observer holds no stored, checked result for this run, so there is nothing to replay from.", true},
	{ReplayUnknownFinding, "The run's checked result has no finding with that id.", true},
	{ReplayProjectGone, "The project's folder is no longer on this machine, so there is no workspace to start a fresh copy from.", true},
	{ReplayNoStart, "The run recorded no start command or no port, so Observer does not know how to start the app or where it answers.", true},
	{ReplayAuditNotClean, "The run changed files in the project outside its own folder, so Observer will not start the app from this workspace. Look at the changes first.", true},
	{ReplayHelperChanged, "The request helper or its settings changed after Observer wrote them, so the run's log cannot be trusted and nothing was replayed.", true},
	{ReplayLogUnavailable, "The run's request log could not be read, so Observer cannot tell whether it was changed and nothing was replayed.", true},
	{ReplayLogChanged, "The run's request log no longer matches what Observer recorded when it checked the result, so the log was edited after that and nothing was replayed.", true},
	{ReplayNoLog, "This run kept no request log, so Observer holds no recorded requests to replay from.", true},
	{ReplayNoRequest, "The finding stores no request that can be sent again.", true},
	{ReplayNoControl, "The finding has no control request on record, so there is nothing to compare the attack with.", true},
	{ReplayControlIncomplete, "The control request's body was longer than the copy Observer keeps, so it cannot be sent again as it was.", true},
	{ReplayNoCondition, "The finding records no response condition, so there is nothing to check the answers against.", true},
	{ReplayHiddenCredential, "A request of this finding carries a credential or secret that Observer hid when it stored it, so it cannot be sent again as it was.", true},
	{ReplayWorkspaceTooLarge, "The project is larger than the copy limit and this machine's bubblewrap cannot lay a temporary layer over it, so no fresh copy was made.", false},
	{ReplayNeedsService, "The app did not start, and its start plan says it needs a service that a fresh box does not have.", false},
	{ReplayPrepareFailed, "A preparation step failed in the fresh box before the app could start (the box has no network).", false},
	{ReplayAppExited, "The app exited before it answered.", false},
	{ReplayAppNoAnswer, "The app did not answer within the wait.", false},
	{ReplayBoxFailed, "The fresh box could not be started.", false},
	{ReplaySendFailed, "A request could not be sent to the app in the box.", false},
	{ReplayRecordFailed, "Observer could not write the replay's record, so it did not run the replay.", true},
	{ReplayStopped, "The replay was stopped before it finished.", false},
}

// ReplayReasonOf returns the row for a code.
func ReplayReasonOf(code string) (ReplayReason, bool) {
	for _, r := range ReplayReasons {
		if r.Code == code {
			return r, true
		}
	}
	return ReplayReason{}, false
}

// ReplayWords is the sentence for a code and its detail: the row's sentence,
// then the detail when there is one. An unknown code reads as a failed box.
func ReplayWords(code, detail string) string {
	r, ok := ReplayReasonOf(code)
	if !ok {
		r, _ = ReplayReasonOf(ReplayBoxFailed)
	}
	detail = strings.TrimSpace(clean(detail, MaxReplayDetail))
	if detail == "" {
		return r.Words
	}
	return r.Words + " " + detail
}
