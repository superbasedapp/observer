package credits

import "regexp"

// adjust.go: refunds, credits and chargebacks of a paid charge (design
// section 2.4). Paddle reports each as an adjustment with an action and a
// status; the table below says what the ledger does. Every row lands once
// per adjustment id (the ledger's source_ref), and only once Paddle has
// approved it. The amount is the adjustment's subtotal (before tax, the
// unit the ledger credited), partial amounts included.

// KindRefund is the ledger kind of an adjustment: it reverses a paid
// charge's credit (negative) or restores it (a reversed chargeback,
// positive).
const KindRefund = "refund"

// ChargeKind is what the adjusted transaction paid for.
type ChargeKind string

// The charges an adjustment can follow.
const (
	// ChargeTopUp is credit bought: a top-up session or an auto top-up.
	ChargeTopUp ChargeKind = "topup"
	// ChargeMonthly is a month's pay-as-you-go payment.
	ChargeMonthly ChargeKind = "monthly"
)

// AdjustEffect is what one adjustment does to a wallet.
type AdjustEffect struct {
	// ReverseCents is the refund row: negative takes the credit (or the
	// payment) back, positive restores it.
	ReverseCents int64
	// WriteOffCents is a write-off row beside it: a refunded monthly
	// payment is forgiven, never billed again at the next close.
	WriteOffCents int64
	// Hold puts the wallet on hold (a chargeback), with HoldReason.
	Hold       bool
	HoldReason string
	// Lift marks the transaction's chargeback reversed: the wallet's hold
	// is lifted when it is a chargeback hold and no other chargeback of the
	// wallet is still open ([LiftAfterReverse]).
	Lift bool
}

// The holds a chargeback puts on a wallet.
const (
	HoldChargedBack      = "a payment was charged back"
	HoldChargebackOpened = "a chargeback was opened on a payment"
)

// ChargebackHold reports a hold a chargeback put (not the operator's).
func ChargebackHold(reason string) bool {
	return reason == HoldChargedBack || reason == HoldChargebackOpened
}

// LiftAfterReverse decides whether a reversed chargeback lifts the wallet's
// hold: only a chargeback's own hold, and only once none of the wallet's
// chargebacks is open. Any other hold stays for the operator
// (observer-cloud credits lift-hold).
func LiftAfterReverse(held bool, reason string, openChargebacks int) bool {
	return held && ChargebackHold(reason) && openChargebacks == 0
}

// adjustRule is one row of the adjustment table: the first that matches
// decides. status "" matches every status.
type adjustRule struct {
	action string
	status string
	charge ChargeKind // "" matches both
	effect func(cents int64) AdjustEffect
}

func none(int64) AdjustEffect { return AdjustEffect{} }

// adjustRules is the adjustment table.
var adjustRules = []adjustRule{
	// Not decided yet, or turned down: nothing.
	{status: "pending_approval", effect: none},
	{status: "rejected", effect: none},
	{status: "reversed", effect: none},
	// A refund or a credit of credit bought takes that credit back.
	{action: "refund", status: "approved", charge: ChargeTopUp, effect: func(c int64) AdjustEffect { return AdjustEffect{ReverseCents: -c} }},
	{action: "credit", status: "approved", charge: ChargeTopUp, effect: func(c int64) AdjustEffect { return AdjustEffect{ReverseCents: -c} }},
	// A refunded month is forgiven: the payment comes back off the ledger
	// and the same amount is written off, so the debt does not return.
	{action: "refund", status: "approved", charge: ChargeMonthly, effect: func(c int64) AdjustEffect { return AdjustEffect{ReverseCents: -c, WriteOffCents: c} }},
	{action: "credit", status: "approved", charge: ChargeMonthly, effect: func(c int64) AdjustEffect { return AdjustEffect{ReverseCents: -c, WriteOffCents: c} }},
	// A chargeback takes the money back and holds the wallet: a top-up's
	// credit goes, a month's debt returns.
	{action: "chargeback", status: "approved", effect: func(c int64) AdjustEffect {
		return AdjustEffect{ReverseCents: -c, Hold: true, HoldReason: HoldChargedBack}
	}},
	// A warning holds without moving money; a reversed chargeback restores
	// the amount and lifts the chargeback's hold when it was the wallet's
	// last open one (LiftAfterReverse).
	{action: "chargeback_warning", effect: func(int64) AdjustEffect {
		return AdjustEffect{Hold: true, HoldReason: HoldChargebackOpened}
	}},
	{action: "chargeback_reverse", status: "approved", effect: func(c int64) AdjustEffect { return AdjustEffect{ReverseCents: c, Lift: true} }},
}

// Adjust decides what an adjustment of cents (more than zero) on a charge
// does. An action or status the table does not know does nothing.
func Adjust(action, status string, charge ChargeKind, cents int64) AdjustEffect {
	if cents < 0 {
		cents = 0
	}
	for _, r := range adjustRules {
		if (r.action == "" || r.action == action) && (r.status == "" || r.status == status) && (r.charge == "" || r.charge == charge) {
			return r.effect(cents)
		}
	}
	return AdjustEffect{}
}

// AdjustRef is an adjustment's ledger source_ref (once per adjustment id).
func AdjustRef(adjustmentID string) string { return "refund:" + adjustmentID }

// --- imports (accounts/import) --------------------------------------------

// ImportKind is what an imported credit row of a node becomes.
type ImportKind int

// The import outcomes.
const (
	// ImportGrant is a starter or verified row: a grant of this wallet,
	// capped at the grant table.
	ImportGrant ImportKind = iota
	// ImportPaid is a paid row (a top-up, an auto top-up, an operator
	// credit): an import row, bounded per wallet.
	ImportPaid
	// ImportSkip is a row that brings nothing (zero or negative, or a
	// grant already held).
	ImportSkip
)

// paidImportKinds are the node's credit kinds that were paid for.
var paidImportKinds = map[string]bool{"topup": true, "auto_topup": true, "operator": true}

// ImportRow decides one imported credit row (design section 2.5): grants
// are capped at the grant rules and count as this wallet's own (so no
// second $10 or $80), a verified row needs the wallet to own a won card
// claim, and a paid row is an import row bounded by what is left of
// paidLeftCents (the operator's per-wallet bound on imported paid credit).
// It returns the cents to add and the grant kind for a grant.
func ImportRow(c GrantConfig, kind string, cents, grantedCents int64, ownsClaim bool, paidLeftCents int64) (ImportKind, int64, *Refusal) {
	if cents <= 0 {
		return ImportSkip, 0, nil
	}
	switch {
	case kind == GrantStarter || kind == GrantVerified:
		if kind == GrantVerified && !ownsClaim {
			return ImportSkip, 0, nil
		}
		step := c.StepCents(kind, grantedCents)
		if kind == GrantStarter {
			// Nothing when the wallet already holds a grant.
			step = max(step-max(grantedCents, 0), 0)
		}
		step = min(cents, step)
		if step <= 0 {
			return ImportSkip, 0, nil
		}
		return ImportGrant, step, nil
	case paidImportKinds[kind]:
		n := min(cents, max(paidLeftCents, 0))
		if n <= 0 {
			return ImportSkip, 0, nil
		}
		return ImportPaid, n, nil
	}
	return ImportSkip, 0, refuse(statusBadRequest, "bad_import", "credit kind %q is not one a node may import", kind)
}

// DefaultImportPaidMaxCents bounds the paid credit one wallet (and one
// client, across its wallets) may import from a node: none unless the
// operator sets a bound (SBCI_CREDITS_IMPORT_PAID_MAX_CENTS).
const DefaultImportPaidMaxCents = 0

// --- identity (design section 2.3) ----------------------------------------

// identityPattern is a verified identity a wallet can be linked by: an
// Observer account id, proven by a sign-in. Never an email: an address is
// mutable and re-assignable (the platform's no-merge-by-email rule, D18).
var identityPattern = regexp.MustCompile(`^acct:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IdentityOfAccount is the identity key of an Observer account.
func IdentityOfAccount(accountID string) string { return "acct:" + accountID }

// ValidIdentity reports an identity key a wallet may be linked by.
func ValidIdentity(key string) bool { return identityPattern.MatchString(key) }
