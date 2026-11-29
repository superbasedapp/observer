package approvalcore

import "time"

// Match is how a presented call compares with a row's binding.
type Match int

// Matches.
const (
	// MatchExact: the presented call's digest under the CURRENT policy hash
	// equals the row's digest.
	MatchExact Match = iota + 1
	// MatchPolicyChanged: the digests differ only because the policy hash
	// moved (the call is the same under the row's policy hash).
	MatchPolicyChanged
	// MatchChanged: the call itself differs (an argument, the tool, the
	// service or the run id).
	MatchChanged
)

// MatchOf compares a presented call with row: cur is its digest under the
// current policy hash, atRow its digest under the row's policy hash.
func MatchOf(row Record, cur, atRow string) Match {
	switch {
	case cur != "" && cur == row.RequestDigest:
		return MatchExact
	case atRow != "" && atRow == row.RequestDigest:
		return MatchPolicyChanged
	}
	return MatchChanged
}

// Action is what a redemption does with a row.
type Action string

// Actions (one per redemption-table row).
const (
	// ActionWait: still pending; answer 202 approval_required, same id.
	ActionWait Action = "wait"
	// ActionExpire: CAS the open row to expired; answer it.
	ActionExpire Action = "expire"
	// ActionConsume: CAS approved to consumed (single use); admit the call.
	ActionConsume Action = "consume"
	// ActionInvalidate: CAS approved to invalidated (the policy changed).
	ActionInvalidate Action = "invalidate"
	// ActionParkNew: the call changed; nothing consumed, the row stays
	// approved, and the call parks as a new approval.
	ActionParkNew Action = "park_new"
	// ActionAlreadyUsed: the row was consumed; answer 409.
	ActionAlreadyUsed Action = "already_used"
	// ActionRefuse: a reviewer denied it; answer deny with the note.
	ActionRefuse Action = "refuse"
	// ActionClosed: expired or invalidated; answer the status (the app may
	// ask again).
	ActionClosed Action = "closed"
)

// redeemRule is one row of the redemption table, walked top-down; a zero
// field matches anything.
type redeemRule struct {
	status  Status
	expired *bool
	match   Match
	action  Action
}

var (
	yes = func() *bool { b := true; return &b }()
	no  = func() *bool { b := false; return &b }()
)

// redeemTable is the redemption decision (ported from pdp's askTable, with
// this feature's rows; brief scope 1).
var redeemTable = []redeemRule{
	{status: StatusPending, expired: no, action: ActionWait},
	{status: StatusPending, expired: yes, action: ActionExpire},
	{status: StatusApproved, expired: yes, action: ActionExpire},
	{status: StatusApproved, match: MatchExact, action: ActionConsume},
	{status: StatusApproved, match: MatchPolicyChanged, action: ActionInvalidate},
	{status: StatusApproved, match: MatchChanged, action: ActionParkNew},
	{status: StatusConsumed, action: ActionAlreadyUsed},
	{status: StatusDenied, action: ActionRefuse},
	{status: StatusExpired, action: ActionClosed},
	{status: StatusInvalidated, action: ActionClosed},
}

// Resolve walks the redemption table for row and a presented call's match
// at now. A row no rule names (an unknown status) is closed: it never
// admits.
func Resolve(row Record, m Match, now time.Time) Action {
	expired := row.Expired(now)
	for _, r := range redeemTable {
		if r.status != "" && r.status != row.Status {
			continue
		}
		if r.expired != nil && *r.expired != expired {
			continue
		}
		if r.match != 0 && r.match != m {
			continue
		}
		return r.action
	}
	return ActionClosed
}

// Answer is the HTTP answer a redemption gives (the verdict body's fields).
type Answer struct {
	// HTTP is the status code (200, 202 or 409).
	HTTP int
	// Allowed and Decision are the verdict's.
	Allowed  bool
	Decision string
	// Code is the answer code (approval_required, approval_already_used, or
	// "").
	Code string
	// Status is the approval_status reported (the row's after the action).
	Status Status
}

// answerTable maps an action (and, for a closed row, its status) to the
// answer. A row with no Status reports the row's own: a closed row, and the
// row a changed call parked (ActionParkNew), which Park may return already
// approved under the same digest (W3-FIX-A item 4).
var answerTable = map[Action]Answer{
	ActionWait:        {HTTP: 202, Decision: "ask", Code: CodeApprovalRequired, Status: StatusPending},
	ActionParkNew:     {HTTP: 202, Decision: "ask", Code: CodeApprovalRequired},
	ActionExpire:      {HTTP: 200, Decision: "ask", Status: StatusExpired},
	ActionConsume:     {HTTP: 200, Allowed: true, Decision: "allow", Status: StatusConsumed},
	ActionInvalidate:  {HTTP: 200, Decision: "ask", Status: StatusInvalidated},
	ActionAlreadyUsed: {HTTP: 409, Decision: "deny", Code: CodeApprovalAlreadyUsed, Status: StatusConsumed},
	ActionRefuse:      {HTTP: 200, Decision: "deny", Status: StatusDenied},
	ActionClosed:      {HTTP: 200, Decision: "ask"},
}

// AnswerFor is the answer of action on row (a closed row, and the new row a
// changed call parked, report their own status).
func AnswerFor(a Action, row Record) Answer {
	ans, ok := answerTable[a]
	if !ok {
		ans = answerTable[ActionClosed]
	}
	if ans.Status == "" {
		ans.Status = row.Status
	}
	return ans
}
