package secassessapi

import "github.com/marmutapp/superbased-observer/internal/secassess"

// The reason codes the screens of the API access test read a fix from. A code
// is a closed word: the server writes the sentence, and the dashboard's table of
// fixes (web/src/lib/secAssessFixes.ts) carries one row for each code listed
// here, which a test in the dashboard package pins in both directions.

// The codes of a check that could not be made (state not_checked) or was left
// out (state skipped) that the run itself decides, not a rule row.
const (
	// ResNotReached: the test ended before it reached this operation.
	ResNotReached = "not_reached"
	// ResUnsendable: the file does not give enough to send this call.
	ResUnsendable = "unsendable"
	// ResLimit: the request limit ended the check.
	ResLimit = "limit"
	// ResNoRecordID: no id of a record of account b was given.
	ResNoRecordID = "no_record_id"
	// ResNeedsAccounts: an account the check needs is not saved.
	ResNeedsAccounts = "needs_accounts"
	// ResNeedsAdmin: the admin account the check compares with is not saved.
	ResNeedsAdmin = "needs_admin"
	// ResCancelled: the test was stopped before this check.
	ResCancelled = "cancelled"
	// ResNeedsTick: the call changes data and the box was not ticked.
	ResNeedsTick = "needs_tick"
	// ResWrongBase: every request the test sent was answered 404, so the base
	// address is probably missing a prefix of the paths (such as /api/v1).
	ResWrongBase = "base_probably_wrong"
)

// WrongBaseWords is the sentence of a reading made from answers that were all a
// 404.
const WrongBaseWords = "Every request the test sent was answered 404, so the base address is probably wrong. It may be missing a prefix such as /api/v1. Edit the address, then start the test again."

// The codes of the refusals of the file and the address that the dashboard adds
// (written as words in security_assess_apitest.go, which a test checks against these)
// to the ones in spec.go (it reads the file itself).
const (
	CodeSpecMissing    = "spec_missing"
	CodeSpecPath       = "spec_path"
	CodeSpecAbsent     = "spec_absent"
	CodeSpecNotFile    = "spec_not_file"
	CodeSpecUnreadable = "spec_unreadable"
	// CodeSameToken: accounts a and b hold the same token, so a check of one
	// account against the other would prove nothing.
	CodeSameToken = "accounts_same_token"
)

// SameTokenWords is the sentence of that refusal.
const SameTokenWords = "Accounts a and b hold the same token, so the app sees one person and a check of one account against the other would prove nothing. Give each account a token of its own."

// RefusalCodes lists every code a refusal of the file or the address can carry.
func RefusalCodes() []string {
	return []string{
		CodeNotLoopback, CodeBaseNoPort, CodeBaseBad, CodeBaseObserver, CodeSwagger2, CodeVersion, CodeExternalRef, CodeNotOpenAPI, CodeFileTooLarge, CodeNoOperations,
		CodeSpecMissing, CodeSpecPath, CodeSpecAbsent, CodeSpecNotFile, CodeSpecUnreadable, CodeSameToken,
	}
}

// ResultReasonCodes lists every code a not_checked or skipped result can carry:
// the run's own and the closed word of each not_checked row of the three rule
// tables. A result that found something, held no mistake or does not apply is
// not a reason and is not listed.
func ResultReasonCodes() []string {
	out := []string{ResNotReached, ResUnsendable, ResLimit, ResNoRecordID, ResNeedsAccounts, ResNeedsAdmin, ResCancelled, ResNeedsTick, ResWrongBase}
	seen := map[string]bool{}
	for _, c := range out {
		seen[c] = true
	}
	for _, table := range [][]rule{noLoginRules, bolaRules, bflaRules} {
		for _, r := range table {
			if r.State == StateNotChecked && !seen[r.Code] {
				seen[r.Code] = true
				out = append(out, r.Code)
			}
		}
	}
	return out
}

// WillReasonCodes lists the plan's will-states that read as a step still to do
// (every one but run, public and not_applicable).
func WillReasonCodes() []string {
	return []string{WillTick, WillAccounts, WillRecord, WillUnsendable}
}

// StopReasonCodes lists the reasons a run ends that leave something for the
// person to do (every one but completed and cancelled, which they chose).
func StopReasonCodes() []string {
	return []string{secassess.StopBudget, secassess.StopTargetUnreachable, secassess.StopDaemonStopped}
}
