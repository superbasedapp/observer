package credits

import "time"

// send.go holds the rules for sending a charge to the payment provider
// (design section 4, "When Paddle refuses a charge") and the one currency
// usage credits takes.

// SendState is where a pending charge's request to the provider stands.
type SendState string

// The send states of a pending charge.
const (
	// SendSending: the charge was opened and its request is being sent (a
	// charge found in this state later was cut off mid-request: unknown).
	SendSending SendState = "sending"
	// SendSent: the provider accepted the request; its webhook settles it.
	SendSent SendState = "sent"
	// SendRetry: the provider refused the request, so nothing was charged;
	// the hourly retry pass sends it again.
	SendRetry SendState = "retry"
	// SendUnknown: no clear answer (no response, a timeout, a server
	// error), so the charge may have been made. Never resent on its own:
	// the operator checks the provider and marks it for a retry.
	SendUnknown SendState = "unknown"
)

// sendRule maps an HTTP answer to a send state; status 0 is no answer.
type sendRule struct {
	lo, hi int
	state  SendState
}

// sendRules is walked top-down; the first row whose range holds the
// status wins.
var sendRules = []sendRule{
	{200, 299, SendSent},
	{408, 408, SendUnknown}, // request timeout: may have been processed
	{429, 429, SendRetry},   // rate limited: not processed
	{400, 499, SendRetry},   // refused (bad request, no permission, not found, conflict)
	{0, 0, SendUnknown},     // no answer
	{500, 599, SendUnknown}, // a server error: may have been processed
}

// SendOutcome classifies one send attempt by the provider's HTTP status (0
// when no answer arrived). Anything the table does not name is unknown.
func SendOutcome(httpStatus int) SendState {
	for _, r := range sendRules {
		if httpStatus >= r.lo && httpStatus <= r.hi {
			return r.state
		}
	}
	return SendUnknown
}

// declineCodes are the provider's error codes for a card that was asked
// and said no: the charge reached the bank, so it is not a refusal to
// resend but a decline, final for that charge.
var declineCodes = map[string]bool{"subscription_payment_declined": true}

// SendDeclined reports a send answer that is a card decline: a 4xx whose
// code says the payment was declined. A declined charge is failed, never
// retried; a declined auto top-up also turns auto top-up off
// (AutoTopUpOffDeclined).
func SendDeclined(httpStatus int, code string) bool {
	return httpStatus >= 400 && httpStatus <= 499 && declineCodes[code]
}

// AutoTopUpOffDeclined is why a declined auto top-up turned auto top-up
// off; it stays off until the customer turns it on again or changes the
// card.
const AutoTopUpOffDeclined = "the card on file declined an auto top-up"

// Resendable reports a pending charge the retry pass may send again.
func Resendable(st SendState) bool { return st == SendRetry }

// OperatorRetryable reports a pending charge the operator may mark for a
// retry, after checking at the provider that nothing was charged.
func OperatorRetryable(st SendState) bool { return st == SendUnknown || st == SendSending }

// ReconcileGrace is how long after a send without a clear answer (or a
// send cut off mid-request) the reconcile pass waits before it reads "not
// at the provider" as "not made": a transaction the provider is still
// creating is not listed yet.
const ReconcileGrace = 10 * time.Minute

// Reconcile decides a pending charge whose send had no clear answer from
// what the provider lists for its subscription: found means it was made
// (sent: its webhook settles it); not found once the grace has passed
// means it was not (retry: the retry pass sends it, under the same
// charge id); otherwise wait (""). A charge in any other state is never
// reconciled.
func Reconcile(st SendState, found bool, sinceSend time.Duration) SendState {
	if !OperatorRetryable(st) {
		return ""
	}
	switch {
	case found:
		return SendSent
	case sinceSend >= ReconcileGrace:
		return SendRetry
	}
	return ""
}

// Currency is the one currency usage credits takes. A provider transaction
// or adjustment in any other currency moves no credit (design section 4).
const Currency = "USD"

// AcceptCurrency reports a provider amount usage credits may read as cents.
func AcceptCurrency(code string) bool { return code == Currency }

// CentPriceMaxQuantity is the most units of the one-cent catalog price one
// charge may carry (Paddle's default price maximum quantity, 999,999).
const CentPriceMaxQuantity = 999_999

// AutoTopUpInput is a wallet as an auto top-up finds it.
type AutoTopUpInput struct {
	Closed, Held bool
	// Off is why auto top-up is off ("" when it is on).
	Off string
	// CapCents is the wallet's spend cap now; MonthCents is what its auto
	// top-ups this month already charged or are charging (paid or
	// pending); Cents is this top-up.
	CapCents, MonthCents, Cents int64
}

// autoTopUpRules are walked top-down: the first that matches refuses.
var autoTopUpRules = []struct {
	match  func(AutoTopUpInput) bool
	status int
	code   string
	msg    string
}{
	{func(in AutoTopUpInput) bool { return in.Closed }, statusConflict, "account_closed", "the account is closed"},
	{func(in AutoTopUpInput) bool { return in.Held }, statusPayment, "account_held", "the account is held: no charge is made until the hold is lifted"},
	{
		func(in AutoTopUpInput) bool { return in.Off != "" }, statusPayment, "auto_topup_off",
		"auto top-up is off because the card on file declined one: turn it on again on the Billing page, or change the card",
	},
	{
		func(in AutoTopUpInput) bool { return in.MonthCents+in.Cents > max(in.CapCents, 0) }, statusPayment, CodeCapReached,
		"this auto top-up would take the month's charges past the spend cap",
	},
}

// SendInput is a pending charge's wallet as a send (the first or a resend)
// finds it.
type SendInput struct {
	// AutoTopUp is the charge's kind (false: a month's charge).
	AutoTopUp, Closed, Held bool
	// Off is why auto top-up is off ("" when it is on).
	Off string
	// CapCents is the wallet's spend cap now; MonthCents is what the other
	// auto top-ups of the charge's month charged or are charging (paid or
	// pending); Cents is the charge. Read for an auto top-up only.
	CapCents, MonthCents, Cents int64
}

// sendRulesOf are walked top-down before every send of a pending charge,
// the first and each resend alike: a held wallet is never charged; an auto
// top-up is not sent for a closed wallet, while auto top-up is off, or
// past the spend cap as it is now (round 3, item 6: a cap lowered after
// the auto top-up was opened binds its resend, like a new one). A month's
// charge on a closed wallet is still sent (the account's final charge).
var sendRulesOf = []struct {
	match  func(SendInput) bool
	status int
	code   string
	msg    string
}{
	{func(in SendInput) bool { return in.AutoTopUp && in.Closed }, statusConflict, "account_closed", "the account is closed"},
	{func(in SendInput) bool { return in.Held }, statusPayment, "account_held", "the account is held: no charge is made until the hold is lifted"},
	{
		func(in SendInput) bool { return in.AutoTopUp && in.Off != "" }, statusPayment, "auto_topup_off",
		"auto top-up is off because the card on file declined one: turn it on again on the Billing page, or change the card",
	},
	{
		func(in SendInput) bool { return in.AutoTopUp && in.MonthCents+in.Cents > max(in.CapCents, 0) }, statusPayment, CodeCapReached,
		"this auto top-up would take the month's charges past the spend cap",
	},
}

// CodeCapReached is the refusal code of an auto top-up past the spend cap.
// Refused at a resend it is final for that charge: the charge is written
// off, nothing was charged, and the same ref asked again answers it.
const CodeCapReached = "cap_reached"

// AutoTopUpPastCap is the refusal an auto top-up written off past the cap
// answers when its ref is asked again.
func AutoTopUpPastCap() *Refusal {
	return &Refusal{Status: statusPayment, Code: CodeCapReached, Msg: "this auto top-up was not made: it would have taken the month's charges past the spend cap"}
}

// CheckSend refuses a send of a pending charge its wallet does not allow
// now (sendRulesOf).
func CheckSend(in SendInput) *Refusal {
	for _, r := range sendRulesOf {
		if r.match(in) {
			return &Refusal{Status: r.status, Code: r.code, Msg: r.msg}
		}
	}
	return nil
}

// CheckAutoTopUp refuses a new auto top-up a closed or held wallet, or one
// that would take the month's auto top-ups past the spend cap, would make.
func CheckAutoTopUp(in AutoTopUpInput) *Refusal {
	for _, r := range autoTopUpRules {
		if r.match(in) {
			return &Refusal{Status: r.status, Code: r.code, Msg: r.msg}
		}
	}
	return nil
}

// FinalChargeFailed reports a charge owed by a card an account deletion
// removed that can never be collected: declined (failed), or refused with
// nothing charged (still pending, waiting for a resend that can never
// come). The deletion's own transaction writes such a charge off, never an
// earlier step (round 4, item 1). A charge sent, or sent without a clear
// answer, is not: its webhook or the reconcile pass settles it.
func FinalChargeFailed(status string, st SendState) bool {
	switch {
	case status == "failed":
		return true
	case status == "pending" && st == SendRetry:
		return true
	}
	return false
}
