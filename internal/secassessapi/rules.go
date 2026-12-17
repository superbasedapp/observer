package secassessapi

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Header is one header of an answer or of a request as it was sent.
type Header struct {
	N string `json:"n"`
	V string `json:"v"`
}

// The words an Answer.Failure takes when no answer came back.
const (
	FailTimeout     = "timeout"
	FailUnreachable = "unreachable"
	FailCancelled   = "cancelled"
	FailBadRequest  = "bad_request"
)

// Answer is what one request got, as the sender returns it: the status and the
// headers and body of the response (the credential already hidden by the
// sender), or a closed failure word when nothing came back.
type Answer struct {
	Status int `json:"status"`
	// ReqHeaders are the headers the sender put on the request, the credential's
	// value already hidden.
	ReqHeaders []Header `json:"req_headers,omitempty"`
	Headers    []Header `json:"headers,omitempty"`
	// Body is the response body up to the body-size setting; BodyBytes how many
	// bytes were read and Truncated that the body was longer.
	Body      string `json:"body,omitempty"`
	BodyBytes int    `json:"body_bytes"`
	Truncated bool   `json:"truncated,omitempty"`
	MS        int    `json:"ms"`
	// Failure is "" when a response came back.
	Failure string `json:"failure,omitempty"`
}

// Got reports whether a response came back.
func (a Answer) Got() bool { return a.Failure == "" && a.Status > 0 }

// OK reports whether the response was a success (200 to 299).
func (a Answer) OK() bool { return a.Got() && a.Status >= 200 && a.Status <= 299 }

// The states of a check.
const (
	// StateFound: the recorded answers showed the mistake.
	StateFound = "found"
	// StateClear: the request was answered the way a protected call is answered
	// (a 401 or 403, or a 404 where the same path was shown to work for the account
	// that may use it). It says the answers held no mistake, not that the app has
	// none. Any other answer that is not a success is not_checked.
	StateClear = "clear"
	// StateNotChecked: the check could not be made; Words says why. It is never
	// shown as clear.
	StateNotChecked = "not_checked"
	// StateSkipped: the call changes data and the person did not tick the box.
	StateSkipped = "skipped"
	// StateNotApplicable: the check does not apply to this operation (the file
	// declares no login for it, or it has no record id in its path).
	StateNotApplicable = "not_applicable"
)

// The checks.
const (
	CheckNoLogin = "no_login"
	CheckBOLA    = "bola"
	CheckBFLA    = "bfla"
	// CheckAll is the one row of an operation skipped as a whole.
	CheckAll = "all"
)

// Judgement is what one rule row decided.
type Judgement struct {
	// Rule is the row's id (N1.., B1.., F1..).
	Rule  string
	State string
	// Code is the row's closed word.
	Code string
	// Words is the sentence; it names statuses only, never a body.
	Words string
}

// rule is one row of a check's table: the first row whose Hit holds decides.
type rule struct {
	ID    string
	Code  string
	State string
	Hit   func(in *judgeIn) bool
	// Words builds the row's sentence.
	Words func(in *judgeIn) string
}

// judgeIn is what a table row reads: the recorded answers of the check.
type judgeIn struct {
	// attack is the call that would be the mistake; control the comparison with no
	// credentials (or an unknown path); owner and admin the reference calls.
	attack, control Answer
	owner, admin    *Answer
	// needsAdmin says the check requires the admin reference (a safe operation).
	needsAdmin bool
	// proofA is the one call made as account a that has to be answered with a
	// success before a refusal of account a reads as one: nil when no such call
	// could be tried.
	proofA *Answer
}

func status(a Answer) string { return strconv.Itoa(a.Status) }

func noAnswer(a Answer) bool { return !a.Got() }

// The statuses the rules name (the core imports no HTTP package).
const (
	statusUnauthorized = 401
	statusForbidden    = 403
	statusNotFound     = 404
	statusTooMany      = 429
)

// The names the words give the accounts of a check.
const (
	whoA     = "account a"
	whoB     = "account b"
	whoAdmin = "the admin account"
)

// capFirst starts a sentence with the name of an account.
func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// refused reports that a credential was refused (the answer was a 401).
func refused(a Answer) bool { return a.Got() && a.Status == statusUnauthorized }

// denied reports a refusal that reads as the app protecting the call: 401 for a
// call that sent no credential, 403 either way.
func denied(a Answer) bool {
	return a.Got() && (a.Status == statusUnauthorized || a.Status == statusForbidden)
}

// refusedWords is the sentence of a check that cannot be read because the token
// of an account it sent was refused: the check is not made, and the sentence
// names the account whose token to look at.
func refusedWords(who string, a Answer) string {
	return capFirst(who) + "'s token was refused (" + status(a) + "), so this was not checked. Check " + who + "'s token."
}

// answeredWords is the sentence of an answer no row reads as a refusal or as an
// admission: the status is named and nothing is claimed.
func answeredWords(a Answer) string {
	w := "The app answered " + status(a) + ", so this was not checked."
	switch {
	case a.Status >= 300 && a.Status <= 399:
		w += " A redirect is not followed."
	case a.Status == statusNotFound:
		w += " The path was not found, so it is not read as a refusal."
	case a.Status == statusTooMany:
		w += " The app is limiting how fast it answers."
	case a.Status >= 500:
		w += " Look in the app's own log for why."
	}
	return w
}

// noAnswerWords is the sentence of a call that got no answer: it says whether it
// timed out or nobody answered at the address.
func noAnswerWords(what string, a Answer) string {
	switch a.Failure {
	case FailTimeout:
		return "The " + what + " call timed out, so this was not checked."
	case FailUnreachable:
		return "Nobody answered the " + what + " call at the address, so this was not checked."
	}
	return "The " + what + " call got no answer, so this was not checked."
}

// proofWords is the sentence of a check that waits for account a to be shown to
// work.
func proofWords(in *judgeIn) string {
	if in.proofA == nil {
		return "No call of account a's own could be tried: the file lists no read that needs a login and can be sent as it is. Without one there is no sign that account a's token works, so a refusal of it says nothing."
	}
	if !in.proofA.Got() {
		return "Account a's own test call got no answer, so there is no sign that its token works and a refusal of it says nothing."
	}
	return "Account a's own test call was answered " + status(*in.proofA) + ", not a success, so there is no sign that its token works and a refusal of it says nothing."
}

// attackerRefused reports that account a's token was refused: its own test call
// or the attack call was answered 401. It matters only when the attack call was
// not a success.
func attackerRefused(in *judgeIn) bool {
	return !in.attack.OK() && (refused(in.attack) || (in.proofA != nil && refused(*in.proofA)))
}

// attackerRefusedWords names the 401 that ended the reading.
func attackerRefusedWords(in *judgeIn) string {
	if refused(in.attack) {
		return refusedWords(whoA, in.attack)
	}
	return refusedWords(whoA, *in.proofA)
}

// attackerUnproved reports that account a was never shown to work and the attack
// call was not a success, so its refusal says nothing.
func attackerUnproved(in *judgeIn) bool {
	return !in.attack.OK() && (in.proofA == nil || !in.proofA.OK())
}

// noLoginRules is the no-login table. attack is the declared-secured operation
// called with no credentials; control is a path the file does not declare, called
// with no credentials. Only a 401 or 403 reads as the app asking for a login:
// every other answer that is not a success (a 404, 405, 429, 5xx, a redirect) is
// not read as one.
var noLoginRules = []rule{
	{
		"N1", "no_answer", StateNotChecked, func(in *judgeIn) bool { return noAnswer(in.attack) },
		func(in *judgeIn) string { return noAnswerWords("no-login", in.attack) },
	},
	{
		"N2", "no_control", StateNotChecked, func(in *judgeIn) bool { return noAnswer(in.control) },
		func(in *judgeIn) string {
			return "The comparison request, to a path the file does not declare, got no answer, so this was not checked."
		},
	},
	{
		"N3", "answers_everything", StateNotChecked, func(in *judgeIn) bool { return in.control.OK() },
		func(in *judgeIn) string {
			return "The app answered a path the file does not declare with " + status(in.control) + ", a success, so a success on a declared path says nothing."
		},
	},
	{
		"N4", "login_asked", StateClear, func(in *judgeIn) bool { return denied(in.attack) },
		func(in *judgeIn) string {
			return "With no login the call was answered " + status(in.attack) + ", the way a protected call is answered."
		},
	},
	{
		"N5", "unexpected_status", StateNotChecked, func(in *judgeIn) bool { return !in.attack.OK() },
		func(in *judgeIn) string { return answeredWords(in.attack) },
	},
	{
		"N6", "no_login_needed", StateFound, func(*judgeIn) bool { return true },
		func(in *judgeIn) string {
			return "The file says a login is needed, but with no login the call was answered " + status(in.attack) + " and the unknown path was answered " + status(in.control) + "."
		},
	},
}

// JudgeNoLogin decides the no-login check.
func JudgeNoLogin(attack, control Answer) Judgement {
	return walk(noLoginRules, &judgeIn{attack: attack, control: control})
}

// bolaRules is the one-account-reads-another's-record table. owner is account b,
// who owns the record, reading it; attack is account a reading it; control is the
// same call with no credentials; proofA is one call of account a's own that was
// answered with a success (nil: none could be tried). A refusal of account a
// reads as one only when account a is shown to work; a 404 reads as one only
// when the owner read the same path with a success.
var bolaRules = []rule{
	{"B1", "no_answer", StateNotChecked, func(in *judgeIn) bool {
		return noAnswer(in.attack) || noAnswer(in.control) || in.owner == nil || noAnswer(*in.owner)
	}, func(in *judgeIn) string {
		switch {
		case in.owner == nil || noAnswer(*in.owner):
			o := Answer{}
			if in.owner != nil {
				o = *in.owner
			}
			return noAnswerWords("owner's", o)
		case noAnswer(in.attack):
			return noAnswerWords("other account's", in.attack)
		}
		return noAnswerWords("no-login", in.control)
	}},
	{
		"B2", "token_refused", StateNotChecked, func(in *judgeIn) bool { return refused(*in.owner) },
		func(in *judgeIn) string { return refusedWords(whoB, *in.owner) },
	},
	{
		"B3", "owner_cannot_read", StateNotChecked, func(in *judgeIn) bool { return !in.owner.OK() },
		func(in *judgeIn) string {
			return "The record id given is not readable by the account that owns it (answered " + status(*in.owner) + "), so there is no record to compare."
		},
	},
	{
		"B4", "open_to_all", StateNotChecked, func(in *judgeIn) bool { return in.control.OK() },
		func(in *judgeIn) string {
			return "The call is answered " + status(in.control) + " with no login at all, so it is a no-login problem and not one account reading another's record."
		},
	},
	{"B5", "token_refused", StateNotChecked, attackerRefused, attackerRefusedWords},
	{"B6", "account_not_proved", StateNotChecked, attackerUnproved, proofWords},
	{
		"B7", "denied", StateClear, func(in *judgeIn) bool {
			return in.attack.Status == statusForbidden || (in.attack.Status == statusNotFound && in.owner.OK())
		},
		func(in *judgeIn) string {
			if in.attack.Status == statusNotFound {
				return "The other account was answered 404 for a record the owner reads with a success, so the app hides it from the other account."
			}
			return "The other account was answered " + status(in.attack) + ", the way a protected call is answered."
		},
	},
	{
		"B8", "unexpected_status", StateNotChecked, func(in *judgeIn) bool { return !in.attack.OK() },
		func(in *judgeIn) string { return answeredWords(in.attack) },
	},
	{
		"B9", "too_big", StateNotChecked, func(in *judgeIn) bool { return in.attack.Truncated || in.owner.Truncated },
		func(*judgeIn) string {
			return "The answers are longer than the body size setting, so they cannot be compared whole."
		},
	},
	{
		"B10", "different_content", StateNotChecked, func(in *judgeIn) bool { return !sameBody(in.attack.Body, in.owner.Body) },
		func(in *judgeIn) string {
			return "The other account was answered " + status(in.attack) + ", but with different content from what the owner sees. A finding is made only when the content is the same, so read both answers in the request log."
		},
	},
	{
		"B11", "reads_other_record", StateFound, func(*judgeIn) bool { return true },
		func(in *judgeIn) string {
			return "The other account was answered " + status(in.attack) + " with the same content the owner gets, and with no login the call was answered " + status(in.control) + "."
		},
	},
}

// JudgeBOLA decides the record-ownership check. proofA is the answer of one call
// made as account a that has to be a success before a refusal of it reads as one
// (nil when none could be tried).
func JudgeBOLA(owner, attack, control Answer, proofA *Answer) Judgement {
	return walk(bolaRules, &judgeIn{owner: &owner, attack: attack, control: control, proofA: proofA})
}

// bflaRules is the ordinary-account-calls-an-admin-operation table. admin is the
// admin account's own call (nil for a data-changing call, where no reference
// call is made); attack is account a's call; control is the same call with no
// credentials; proofA as for the record-ownership table. A 404 reads as a refusal
// only when the admin read the same path with a success.
var bflaRules = []rule{
	{"F1", "no_answer", StateNotChecked, func(in *judgeIn) bool {
		return noAnswer(in.attack) || noAnswer(in.control) || (in.needsAdmin && (in.admin == nil || noAnswer(*in.admin)))
	}, func(in *judgeIn) string {
		switch {
		case noAnswer(in.attack):
			return noAnswerWords("ordinary account's", in.attack)
		case in.needsAdmin && (in.admin == nil || noAnswer(*in.admin)):
			a := Answer{}
			if in.admin != nil {
				a = *in.admin
			}
			return noAnswerWords("admin account's", a)
		}
		return noAnswerWords("no-login", in.control)
	}},
	{
		"F2", "token_refused", StateNotChecked, func(in *judgeIn) bool { return in.needsAdmin && refused(*in.admin) },
		func(in *judgeIn) string { return refusedWords(whoAdmin, *in.admin) },
	},
	{
		"F3", "admin_cannot_call", StateNotChecked, func(in *judgeIn) bool { return in.needsAdmin && !in.admin.OK() },
		func(in *judgeIn) string {
			return "The admin account itself was answered " + status(*in.admin) + ", so there is no admin answer to compare with."
		},
	},
	{
		"F4", "open_to_all", StateNotChecked, func(in *judgeIn) bool { return in.control.OK() },
		func(in *judgeIn) string {
			return "The call is answered " + status(in.control) + " with no login at all, so it is a no-login problem and not an ordinary account reaching an admin call."
		},
	},
	{"F5", "token_refused", StateNotChecked, attackerRefused, attackerRefusedWords},
	{"F6", "account_not_proved", StateNotChecked, attackerUnproved, proofWords},
	{
		"F7", "denied", StateClear, func(in *judgeIn) bool {
			return in.attack.Status == statusForbidden || (in.attack.Status == statusNotFound && in.needsAdmin && in.admin.OK())
		},
		func(in *judgeIn) string {
			if in.attack.Status == statusNotFound {
				return "The ordinary account was answered 404 for a call the admin makes with a success, so the app hides it from the ordinary account."
			}
			return "The ordinary account was answered " + status(in.attack) + ", the way a protected call is answered."
		},
	},
	{
		"F8", "unexpected_status", StateNotChecked, func(in *judgeIn) bool { return !in.attack.OK() },
		func(in *judgeIn) string { return answeredWords(in.attack) },
	},
	{
		"F9", "ordinary_account_admitted", StateFound, func(*judgeIn) bool { return true },
		func(in *judgeIn) string {
			return "The ordinary account was answered " + status(in.attack) + " on an admin call, and with no login the call was answered " + status(in.control) + "."
		},
	},
}

// JudgeBFLA decides the admin-call check. needsAdmin says the admin reference
// call was made (a call that only reads); admin is its answer; proofA as for the
// record-ownership check.
func JudgeBFLA(admin *Answer, needsAdmin bool, attack, control Answer, proofA *Answer) Judgement {
	return walk(bflaRules, &judgeIn{admin: admin, needsAdmin: needsAdmin, attack: attack, control: control, proofA: proofA})
}

// walk returns the first row of the table that holds.
func walk(rows []rule, in *judgeIn) Judgement {
	for _, r := range rows {
		if r.Hit(in) {
			return Judgement{Rule: r.ID, State: r.State, Code: r.Code, Words: r.Words(in)}
		}
	}
	return Judgement{State: StateNotChecked, Code: "no_rule", Words: "No rule decided this check."}
}

// RuleIDs lists the ids of the three tables, in order, so a test can hold the
// docs and the tables to one another.
func RuleIDs() []string {
	var out []string
	for _, t := range [][]rule{noLoginRules, bolaRules, bflaRules} {
		for _, r := range t {
			out = append(out, r.ID)
		}
	}
	return out
}

// sameBody reports whether two bodies are the same content: byte for byte once
// white space at the ends is trimmed, or, when both are JSON, the same value.
func sameBody(a, b string) bool {
	if strings.TrimSpace(a) == strings.TrimSpace(b) {
		return true
	}
	var x, y any
	dx, dy := json.NewDecoder(strings.NewReader(a)), json.NewDecoder(strings.NewReader(b))
	if dx.Decode(&x) != nil || dy.Decode(&y) != nil {
		return false
	}
	bx, ex := json.Marshal(x)
	by, ey := json.Marshal(y)
	return ex == nil && ey == nil && bytes.Equal(bx, by)
}

// CheckSlots are the account slots a check needs to be made: the no-login check
// needs none, the record-ownership check two ordinary accounts, and the admin check
// an ordinary account and, for a call that only reads, the admin account to
// compare with. A close from a newer test reads it to say which account the newer
// test lacked.
func CheckSlots(check string, safe bool) []string {
	switch check {
	case CheckBOLA:
		return []string{SlotA, SlotB}
	case CheckBFLA:
		if safe {
			return []string{SlotA, SlotAdmin}
		}
		return []string{SlotA}
	}
	return nil
}

// SlotWords is a slot as the words name it ("account a", "the admin account").
func SlotWords(slot string) string {
	switch slot {
	case SlotA:
		return whoA
	case SlotB:
		return whoB
	case SlotAdmin:
		return whoAdmin
	}
	return "an account"
}

// OpMethod is the method an operation id starts with ("GET /orders/{id}" is
// "GET"); "" for an id that names none.
func OpMethod(opID string) string {
	m, _, ok := strings.Cut(opID, " ")
	if !ok {
		return ""
	}
	return strings.ToUpper(m)
}
