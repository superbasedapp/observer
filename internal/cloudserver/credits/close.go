package credits

import "time"

// Split is how one ref's closed month is paid: by
// credit first, then billed to the card on file; with no card the rest is
// forgiven.
type Split struct {
	UsageCents    int64
	CreditCents   int64
	BilledCents   int64
	ForgivenCents int64
}

// SplitCost applies creditLeft (cents, may be zero or negative) to a
// month's cost.
func SplitCost(cost, creditLeft int64, card bool) Split {
	s := Split{UsageCents: cost, CreditCents: min(max(creditLeft, 0), max(cost, 0))}
	rest := cost - s.CreditCents
	if rest <= 0 {
		return s
	}
	if card {
		s.BilledCents = rest
	} else {
		s.ForgivenCents = rest
	}
	return s
}

// SpreadNotBilled shares a wallet's month write-off (past the cap, or with
// no card) among the month's invoices, so each shows what was billed and
// what was not: billed are the invoices' billed amounts in their order, and
// the result is how much of each is not billed. Each share is in
// proportion to the invoice's billed amount, rounded down, and the cents
// left by rounding go one each to the invoices with the largest remainder
// (the earlier on a tie). The shares never exceed an invoice's billed
// amount and sum to min(cents, the billed total).
func SpreadNotBilled(billed []int64, cents int64) []int64 {
	out := make([]int64, len(billed))
	var total int64
	for _, b := range billed {
		total += max(b, 0)
	}
	cents = min(max(cents, 0), total)
	if cents == 0 {
		return out
	}
	rem := make([]int64, len(billed))
	var given int64
	for i, b := range billed {
		b = max(b, 0)
		out[i] = b * cents / total
		rem[i] = b * cents % total
		given += out[i]
	}
	for left := cents - given; left > 0; left-- {
		best := -1
		for i := range billed {
			if out[i] < max(billed[i], 0) && (best < 0 || rem[i] > rem[best]) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		out[best]++
		rem[best] = -1
	}
	return out
}

// CloseInput is a wallet at its month close.
type CloseInput struct {
	// BalanceCents is the ledger's sum after the month's usage rows.
	BalanceCents int64
	// OwedChargeCents are earlier monthly charges whose amount is still
	// owed (pending in any send state, or failed and waiting for a card):
	// already being collected, so never charged again in this month's.
	OwedChargeCents int64
	// Chargeable is a chargeable card on file now.
	Chargeable bool
	// HadCard is a chargeable card on file at any time before the month
	// ended: the month's debt is owed, kept and charged when a card is
	// back, never forgiven.
	HadCard bool
	// CapCents is the most the month may bill under its spend caps
	// (BillableLimit).
	CapCents int64
}

// ClosePlan is what the month close does: one charge, and the write-offs
// that keep anything past the cap (or with no card ever) from being
// billed. Wait is a charge owed while no chargeable card is on file now:
// opened, not sent, until a card is.
type ClosePlan struct {
	OwedCents    int64
	ChargeCents  int64
	OverCapCents int64
	NoCardCents  int64
	Wait         bool
}

// Close plans a wallet's month close (design section 2.1): what is owed
// (the debt, less the earlier charges still collecting it) is charged up
// to the cap and the rest written off. A refund's own debt is not part of
// it: the refund wrote it off when it landed ([RefundShield]). With no card ever on
// file by the month's end all of it is written off; with a card on file
// then but none now, the charge waits for one.
func Close(in CloseInput) ClosePlan {
	owed := Owed(in.BalanceCents, in.OwedChargeCents)
	p := ClosePlan{OwedCents: owed}
	if owed == 0 {
		return p
	}
	if !in.HadCard && !in.Chargeable {
		p.NoCardCents = owed
		return p
	}
	p.ChargeCents = min(owed, max(in.CapCents, 0))
	p.OverCapCents = owed - p.ChargeCents
	p.Wait = p.ChargeCents > 0 && !in.Chargeable
	return p
}

// CapChange is one change of a wallet's spend cap, with the month's
// pay-as-you-go spend at that moment (Position.MonthPAYGCents).
type CapChange struct {
	At        time.Time
	From, To  int64
	PAYGCents int64
}

// BillableLimit is the most a month's close may bill (design section 2.1):
// pay-as-you-go usage is billable under the spend cap in force when it
// accrued. A raise takes effect at once, for the usage that follows; a
// lowering takes effect at once too, but never un-bills what was already
// billable. So a month bills at most max(the cap at its end, the billable
// usage accrued when the cap was lowered): $0 from day one bills nothing,
// a raise for a second (no usage in it) binds nobody, and a lowering at
// the month's end erases nothing.
//
// changes are the wallet's cap changes in time order (those before start
// or at or after end only tell the cap in force at those moments);
// current is the cap now; owedCents is what the month owes at its close,
// the pay-as-you-go spend at its end.
func BillableLimit(changes []CapChange, current int64, start, end time.Time, owedCents int64) int64 {
	// The cap in force at the month's start: the first change at or after
	// it was made from it; with none, the cap now.
	segCap := current
	for _, c := range changes {
		if !c.At.Before(start) {
			segCap = c.From
			break
		}
	}
	var billable, payg int64
	accrue := func(to int64) {
		grew := max(to-payg, 0)
		billable = min(billable+grew, max(segCap, billable))
		payg = max(to, payg)
	}
	for _, c := range changes {
		if c.At.Before(start) || !c.At.Before(end) {
			continue
		}
		accrue(c.PAYGCents)
		segCap = c.To
	}
	accrue(owedCents)
	return billable
}

// Owed is what a month close owes: the wallet's debt less the earlier
// monthly charges still collecting part of it.
func Owed(balanceCents, owedChargeCents int64) int64 {
	return max(-balanceCents-max(owedChargeCents, 0), 0)
}

// Merge is what moving a ref's wallet onto another does (design section
// 2.3): the unused grant is written off on the old wallet, the rest of its
// balance (credit or debt) is transferred.
type Merge struct {
	GrantWriteOffCents int64
	TransferCents      int64
}

// MergePlan plans a merge from the old wallet's balance, its grants and
// its paid credit (top-ups, imports, transfers in, less refunds). Usage
// spends the grant first, so the grant still unused is what the balance
// holds past the paid credit, at most the grant; that is written off and
// everything else (all paid credit left, or a debt) moves.
func MergePlan(balanceCents, grantCents, paidCents int64) Merge {
	w := min(max(balanceCents-max(paidCents, 0), 0), max(grantCents, 0))
	return Merge{GrantWriteOffCents: w, TransferCents: balanceCents - w}
}

// RefundShield is the write-off a refund (or chargeback) adds when it
// lands: exactly the debt the refund itself left, so that debt is never
// collected from the card, and nothing more. before and after are the
// wallet's balance either side of the refund's rows. A refund of credit
// still unspent leaves no debt (the credit is simply gone); one of credit
// already spent leaves the spent part; a debt that was there before stays
// owed.
func RefundShield(before, after int64) int64 {
	return max(max(-after, 0)-max(-before, 0), 0)
}

// Unshield is the write-off a reversed chargeback takes back: the money
// came back, so the shield its chargeback added (shielded, less what
// earlier reversals took back) goes, up to the amount restored.
func Unshield(shielded, restored int64) int64 {
	return min(max(shielded, 0), max(restored, 0))
}
