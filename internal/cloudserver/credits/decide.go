package credits

import "fmt"

// Position is a wallet's state as the live decision reads it. Amounts are
// cents.
type Position struct {
	// BalanceCents is the ledger's sum: grants, top-ups and payments less
	// the usage of closed months.
	BalanceCents int64
	// OpenUsageCents is the rated usage not closed into the ledger yet
	// (every open month); MonthUsageCents the current month's part of it,
	// with later months billed past a closed current month included.
	OpenUsageCents  int64
	MonthUsageCents int64
	// Paying is a chargeable card on file.
	Paying bool
	// Held is an operator hold, with its reason.
	Held       bool
	HeldReason string
	// Closed is a wallet with no open ref left.
	Closed bool
	// PaymentFailed is a monthly charge that failed and is not paid yet.
	PaymentFailed bool
	// CapCents is the monthly pay-as-you-go spend cap.
	CapCents int64
}

// CreditLeftCents is the balance less the open usage (negative once
// pay-as-you-go has started).
func (p Position) CreditLeftCents() int64 { return p.BalanceCents - p.OpenUsageCents }

// MonthPAYGCents is this month's pay-as-you-go spend: the part of the
// month's usage the credit does not cover.
func (p Position) MonthPAYGCents() int64 {
	owed := max(-p.CreditLeftCents(), 0)
	return min(owed, max(p.MonthUsageCents, 0))
}

// Verdict is the live decision: what the signed entitlement carries.
type Verdict struct {
	MayCreate bool
	// Code is the refusal's stable code ("" when allowed).
	Code string
	// Reason is the refusal in words ("" when allowed).
	Reason string
}

// Decision codes.
const (
	CodeHeld             = "held"
	CodeAccountClosed    = "account_closed"
	CodePaymentFailed    = "payment_failed"
	CodeCreditsExhausted = "credits_exhausted"
	CodeSpendCapReached  = "spend_cap_reached"
)

// decideRule is one row of the decision table: the first that matches
// decides.
type decideRule struct {
	name   string
	match  func(Position) bool
	allow  bool
	code   string
	reason func(Position) string
}

// decideRules is the decision table (design section 6), top to bottom.
var decideRules = []decideRule{
	{
		name: "operator hold", match: func(p Position) bool { return p.Held }, code: CodeHeld,
		reason: func(p Position) string {
			if p.HeldReason != "" {
				return "held by billing: " + p.HeldReason
			}
			return "held by billing"
		},
	},
	{
		name: "closed", match: func(p Position) bool { return p.Closed }, code: CodeAccountClosed,
		reason: func(Position) string { return "this billing account is closed" },
	},
	{
		name: "payment failed", match: func(p Position) bool { return p.PaymentFailed }, code: CodePaymentFailed,
		reason: func(Position) string {
			return "the last monthly charge to the card on file failed: update the card on the Billing page"
		},
	},
	{name: "credit left", match: func(p Position) bool { return p.CreditLeftCents() > 0 }, allow: true},
	{
		name: "no card", match: func(p Position) bool { return !p.Paying }, code: CodeCreditsExhausted,
		reason: func(Position) string {
			return "the usage credit is used up: add a card on the Billing page to continue pay-as-you-go"
		},
	},
	{
		name: "spend cap", match: func(p Position) bool { return p.MonthPAYGCents() >= p.CapCents }, code: CodeSpendCapReached,
		reason: func(p Position) string {
			return fmt.Sprintf("the monthly spend cap of %s is reached: raise it on the Billing page, or wait for next month", USD(p.CapCents))
		},
	},
	{name: "paying", match: func(Position) bool { return true }, allow: true},
}

// Decide walks the decision table.
func Decide(p Position) Verdict {
	for _, r := range decideRules {
		if !r.match(p) {
			continue
		}
		if r.allow {
			return Verdict{MayCreate: true}
		}
		return Verdict{Code: r.code, Reason: r.reason(p)}
	}
	return Verdict{MayCreate: true}
}

// USD formats cents as dollars ("$100", "$12.50").
func USD(c int64) string {
	sign := ""
	if c < 0 {
		sign, c = "-", -c
	}
	if c%100 == 0 {
		return fmt.Sprintf("%s$%d", sign, c/100)
	}
	return fmt.Sprintf("%s$%d.%02d", sign, c/100, c%100)
}
