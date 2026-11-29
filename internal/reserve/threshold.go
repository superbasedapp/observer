package reserve

import "math/bits"

// threshold.go decides whether a committed amount has reached a percentage
// of its cap: the settle-time threshold alerts of the AI gateway (80, 95 and
// 100 percent; lane W2-BUDSCOPE, gap row A16, send-back B6). The ledger
// (gwstore) reads its window totals and hands the integers here; it never
// compares a committed amount to a cap itself.

// ThresholdAmount is one unit of a cap as a threshold check reads it, in
// integers (USD in micro-dollars, tokens, requests) so a crossing is exact.
type ThresholdAmount struct {
	// Committed is what the window holds against the cap: settled plus
	// held.
	Committed int64
	// Cap is the cap in the same unit. Zero or less is no cap in the unit.
	Cap int64
}

// thresholdRule is one row of thresholdRules.
type thresholdRule struct {
	name    string
	reached bool
	match   func(a ThresholdAmount, pct int64) bool
}

// The threshold rule names.
const (
	// RuleThresholdNoCap: the unit is not capped, so nothing is reached.
	RuleThresholdNoCap = "no_cap"
	// RuleThresholdBadPercent: a percentage of zero or less names no
	// threshold, so nothing is reached (it would otherwise fire on an empty
	// window).
	RuleThresholdBadPercent = "invalid_percent"
	// RuleThresholdNothingCommitted: a negative or zero committed amount
	// has reached no threshold.
	RuleThresholdNothingCommitted = "nothing_committed"
	// RuleThresholdReached: committed is at least pct percent of the cap.
	RuleThresholdReached = "reached"
	// RuleThresholdBelow: everything else.
	RuleThresholdBelow = "below"
)

// thresholdRules decide one amount against one percentage, top-down, first
// match wins; the last row always matches. A function, not a package
// variable, so the table is never shared mutable state.
func thresholdRules() []thresholdRule {
	return []thresholdRule{
		{name: RuleThresholdNoCap, match: func(a ThresholdAmount, _ int64) bool { return a.Cap <= 0 }},
		{name: RuleThresholdBadPercent, match: func(_ ThresholdAmount, pct int64) bool { return pct <= 0 }},
		{name: RuleThresholdNothingCommitted, match: func(a ThresholdAmount, _ int64) bool { return a.Committed <= 0 }},
		{name: RuleThresholdReached, reached: true, match: func(a ThresholdAmount, pct int64) bool {
			return atLeastPercent(uint64(a.Committed), uint64(a.Cap), uint64(pct))
		}},
		{name: RuleThresholdBelow, match: func(ThresholdAmount, int64) bool { return true }},
	}
}

// atLeastPercent reports committed*100 >= pct*capAmount, exactly, in 128
// bits so neither product can overflow.
func atLeastPercent(committed, capAmount, pct uint64) bool {
	lh, ll := bits.Mul64(committed, 100)
	rh, rl := bits.Mul64(pct, capAmount)
	if lh != rh {
		return lh > rh
	}
	return ll >= rl
}

// thresholdRuleFor walks thresholdRules for one amount, returning the rule
// that decided it.
func thresholdRuleFor(a ThresholdAmount, pct int64) thresholdRule {
	for _, r := range thresholdRules() {
		if r.match(a, pct) {
			return r
		}
	}
	return thresholdRule{name: RuleThresholdBelow}
}

// ThresholdReached reports whether a's committed amount is at least pct
// percent of its cap.
func ThresholdReached(a ThresholdAmount, pct int64) bool {
	return thresholdRuleFor(a, pct).reached
}

// FirstThresholdReached returns the index of the first of a cap's amounts,
// in the caller's order, whose committed amount is at least pct percent of
// its cap; false when none is.
func FirstThresholdReached(amounts []ThresholdAmount, pct int64) (int, bool) {
	for i, a := range amounts {
		if ThresholdReached(a, pct) {
			return i, true
		}
	}
	return -1, false
}
