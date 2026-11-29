package reserve

import "math"

// The clamp (AI gateway seam S-5, lane W1-BUD): a hold whose worst case a
// hard cap cannot cover is admitted with its OUTPUT lowered to the largest
// size the tightest cap can still pay for, when the caller allows it and
// that size is at least the caller's floor. The input half of the worst case
// is fixed (the prompt is already written); only the output half shrinks.

// ClampRequest is one hold to size against the caps in scope.
type ClampRequest struct {
	// Allowed is the caller's switch (the org's budget_clamp); false
	// refuses, today's behaviour.
	Allowed bool
	// Limits are the caps in scope with their committed spend, as Admit
	// read them. Soft Limits are skipped: a soft cap warns, it never
	// constrains. A UnitCount Limit is not output-sized and is skipped.
	Limits []Limit
	// InputUSD and InputTokens are the fixed input half of the worst case.
	InputUSD    float64
	InputTokens float64
	// OutputUSDPerToken prices one output token (zero: the USD caps bound
	// only the input).
	OutputUSDPerToken float64
	// Completions is how many completions the output cap applies to (n,
	// best_of): the output worst case is PerCompletion times Completions.
	Completions int64
	// MaxPerCompletion is the per-completion output cap the full worst case
	// priced; MinPerCompletion the floor below which a clamped answer is
	// refused (zero or less is 1).
	MaxPerCompletion int64
	MinPerCompletion int64
}

// ClampVerdict is the clamp's outcome.
type ClampVerdict string

// The clamp verdicts.
const (
	// ClampAdmit: the full output fits every cap; no clamp is needed (a
	// caller that was refused for another reason keeps that refusal).
	ClampAdmit ClampVerdict = "admit"
	// ClampAdmitClamped: admit with the output lowered to PerCompletion.
	ClampAdmitClamped ClampVerdict = "admit_clamped"
	// ClampRefuse: refuse, as without a clamp.
	ClampRefuse ClampVerdict = "refuse"
)

// The clamp rule names.
const (
	RuleClampOff        = "clamp_off"
	RuleClampNoTerms    = "clamp_no_terms"
	RuleClampFitsWhole  = "clamp_fits_whole"
	RuleClampReduced    = "clamp_reduced"
	RuleClampBelowFloor = "clamp_below_floor"
)

// ClampDecision is the verdict on a ClampRequest.
type ClampDecision struct {
	Verdict ClampVerdict
	// PerCompletion is the largest per-completion output every hard cap
	// can pay for, capped at MaxPerCompletion (negative: none fits).
	PerCompletion int64
	// EstimateUSD and EstimateTokens are the worst case at PerCompletion:
	// what a clamped hold reserves, exactly.
	EstimateUSD    float64
	EstimateTokens float64
	// Binding is the unit of the tightest cap ("" when no cap binds).
	Binding Unit
	// Rule is the rule that decided.
	Rule string
}

// fitTolerance keeps a computed fit a hair inside its cap, so the rounding
// of the division never lands the clamped worst case a few ULPs over it.
const fitTolerance = 1e-9

// outputFit returns how many output tokens (across every completion) l can
// still pay for after the input half, and whether l bounds the output at
// all. A Limit whose input already exceeds its headroom fits -1.
func outputFit(r ClampRequest, l Limit) (float64, bool) {
	if !finite(l.Cap) || !finite(l.Committed) {
		return -1, true
	}
	headroom := l.Cap - l.Committed
	switch l.Unit {
	case UnitTokens:
		return math.Floor(headroom - r.InputTokens - fitTolerance), true
	case UnitUSD:
		left := headroom - r.InputUSD
		if r.OutputUSDPerToken <= 0 || !finite(r.OutputUSDPerToken) {
			if left < 0 {
				return -1, true
			}
			return 0, false
		}
		return math.Floor(left/r.OutputUSDPerToken - fitTolerance), true
	default:
		return 0, false
	}
}

// clampFit is the tightest fit per completion over the hard caps, and the
// binding cap's unit; max when no cap bounds the output.
func clampFit(r ClampRequest) (int64, Unit) {
	per, binding := float64(r.MaxPerCompletion), Unit("")
	n := float64(max(r.Completions, 1))
	for _, l := range r.Limits {
		if l.Soft {
			continue
		}
		fit, bounds := outputFit(r, l)
		if !bounds {
			continue
		}
		p := math.Floor(fit / n)
		if fit < 0 {
			p = -1
		}
		if p < per {
			per, binding = p, l.Unit
		}
	}
	return int64(per), binding
}

// clampRule is one row of clampRules.
type clampRule struct {
	name    string
	verdict ClampVerdict
	match   func(r ClampRequest, per int64) bool
}

// clampRules decide a ClampRequest, top-down, first match wins; the last row
// always matches. A function, not a package variable, so the table is never
// shared mutable state.
func clampRules() []clampRule {
	return []clampRule{
		{name: RuleClampOff, verdict: ClampRefuse, match: func(r ClampRequest, _ int64) bool { return !r.Allowed }},
		{name: RuleClampNoTerms, verdict: ClampRefuse, match: func(r ClampRequest, _ int64) bool {
			return r.MaxPerCompletion <= 0 || r.Completions <= 0 || !finite(r.InputUSD) || !finite(r.InputTokens) ||
				r.InputUSD < 0 || r.InputTokens < 0
		}},
		{name: RuleClampFitsWhole, verdict: ClampAdmit, match: func(r ClampRequest, per int64) bool { return per >= r.MaxPerCompletion }},
		{name: RuleClampReduced, verdict: ClampAdmitClamped, match: func(r ClampRequest, per int64) bool { return per >= max(r.MinPerCompletion, 1) }},
		{name: RuleClampBelowFloor, verdict: ClampRefuse, match: func(ClampRequest, int64) bool { return true }},
	}
}

// Clamp sizes a hold's output to the tightest hard cap in scope. With
// ClampAdmitClamped the hold reserves EstimateUSD and EstimateTokens, the
// worst case at the clamped output, exactly; the caller decides it again
// with Admit at those estimates before writing it.
func Clamp(r ClampRequest) ClampDecision {
	per, binding := clampFit(r)
	for _, rule := range clampRules() {
		if !rule.match(r, per) {
			continue
		}
		d := ClampDecision{Verdict: rule.verdict, PerCompletion: per, Binding: binding, Rule: rule.name}
		if rule.verdict == ClampAdmitClamped {
			out := float64(per) * float64(r.Completions)
			d.EstimateUSD = r.InputUSD + out*r.OutputUSDPerToken
			d.EstimateTokens = r.InputTokens + out
		}
		return d
	}
	return ClampDecision{Verdict: ClampRefuse, PerCompletion: per, Rule: RuleClampBelowFloor}
}
