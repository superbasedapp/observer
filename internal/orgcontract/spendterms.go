package orgcontract

// The one definition of reserved vs settled spend (v1.49.0, tracker row
// CV3-36, lead decision in round 3; docs/budgets.md "Settled, reserved,
// held now, committed, remaining"). Budgets, the AI gateway's Calls tab,
// Analytics / Cost and the Explorer use these words and these JSON field
// names, so the same dollar is never "spent" on one page and "booked" on
// another, and "reserved" never means two things.
//
//   - reserved:  the hold placed for ONE call: its worst case, held against
//     every budget from admission until the call closes (the Calls tab's
//     reserved_usd). It stays the call's reserved figure after it settles.
//   - settled:   what completed calls actually cost (the provider's usage,
//     priced; a call whose usage never came back is settled at its
//     worst case, never at zero).
//   - held now:  the reserved holds STILL OPEN on a meter: the worst case of
//     the calls in flight right now. The gateway admits a call only if its
//     worst case fits, and releases the difference when the call settles.
//     Only the AI gateway's ledger holds; a meter fed by traces has nothing
//     in flight and holds zero. (Round 2 named this figure reserved_usd;
//     that name now means only a call's own hold.)
//   - committed: settled + held now. The number the next refusal is decided
//     on, and the number a budget's percentage is computed from.
//   - remaining: the cap minus committed, never below zero (no cap: none).
//
// A meter reports settled, held now, committed and remaining in dollars and,
// when it counts them, tokens.

// Spend term names, for labels and logs (the JSON field names below carry
// the same words).
const (
	SpendReserved  = "reserved"
	SpendSettled   = "settled"
	SpendHeld      = "held"
	SpendCommitted = "committed"
	SpendRemaining = "remaining"
)

// SpendFigures is one meter's spend in the shared vocabulary. Remaining is
// nil when the meter has no cap in that unit.
type SpendFigures struct {
	SettledUSD      float64  `json:"settled_usd"`
	HeldUSD         float64  `json:"held_usd"`
	CommittedUSD    float64  `json:"committed_usd"`
	RemainingUSD    *float64 `json:"remaining_usd,omitempty"`
	SettledTokens   int64    `json:"settled_tokens"`
	HeldTokens      int64    `json:"held_tokens"`
	CommittedTokens int64    `json:"committed_tokens"`
	RemainingTokens *int64   `json:"remaining_tokens,omitempty"`
}

// NewSpendFigures builds a meter's figures from what completed calls cost
// (settled) and what calls in flight still hold (held now), against its caps
// (a cap of zero or less is no cap). Negative inputs count as zero. It is
// pure.
func NewSpendFigures(settledUSD, heldUSD float64, settledTokens, heldTokens int64, capUSD float64, capTokens int64) SpendFigures {
	f := SpendFigures{
		SettledUSD: max(settledUSD, 0), HeldUSD: max(heldUSD, 0),
		SettledTokens: max(settledTokens, 0), HeldTokens: max(heldTokens, 0),
	}
	f.CommittedUSD = f.SettledUSD + f.HeldUSD
	f.CommittedTokens = f.SettledTokens + f.HeldTokens
	if capUSD > 0 {
		r := max(capUSD-f.CommittedUSD, 0)
		f.RemainingUSD = &r
	}
	if capTokens > 0 {
		r := max(capTokens-f.CommittedTokens, 0)
		f.RemainingTokens = &r
	}
	return f
}
