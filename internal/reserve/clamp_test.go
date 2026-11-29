package reserve

import (
	"math"
	"testing"
)

// clampBase is a request that does not fit its USD cap: input $0.10,
// output $0.001 a token, one completion, 1000 tokens asked for, floor 100.
func clampBase(limits ...Limit) ClampRequest {
	return ClampRequest{
		Allowed: true, Limits: limits,
		InputUSD: 0.10, InputTokens: 400, OutputUSDPerToken: 0.001,
		Completions: 1, MaxPerCompletion: 1000, MinPerCompletion: 100,
	}
}

// TestClampRules is one case per clampRules row: admit, admit-clamped and
// refuse.
func TestClampRules(t *testing.T) {
	t.Parallel()
	off := clampBase(usd("a", 1, 0.5, 1.1, false))
	off.Allowed = false
	noTerms := clampBase(usd("a", 1, 0.5, 1.1, false))
	noTerms.MaxPerCompletion = 0
	cases := []struct {
		name    string
		r       ClampRequest
		verdict ClampVerdict
		rule    string
		per     int64
	}{
		{name: "the switch off refuses as today", r: off, verdict: ClampRefuse, rule: RuleClampOff, per: 399},
		{name: "no terms cannot size an output", r: noTerms, verdict: ClampRefuse, rule: RuleClampNoTerms, per: 0},
		{name: "the full output fits: no clamp", r: clampBase(usd("a", 5, 0, 1.1, false)), verdict: ClampAdmit, rule: RuleClampFitsWhole, per: 1000},
		// $1 cap, $0.5 committed, $0.10 input: $0.40 left buys 399 tokens
		// (one hair inside, fitTolerance).
		{name: "the headroom buys less than asked: clamp", r: clampBase(usd("a", 1, 0.5, 1.1, false)), verdict: ClampAdmitClamped, rule: RuleClampReduced, per: 399},
		{name: "below the floor refuses", r: clampBase(usd("a", 1, 0.85, 1.1, false)), verdict: ClampRefuse, rule: RuleClampBelowFloor, per: 49},
	}
	if len(cases) != len(clampRules()) {
		t.Fatalf("%d cases for %d rows", len(cases), len(clampRules()))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			d := Clamp(c.r)
			if d.Verdict != c.verdict || d.Rule != c.rule || d.PerCompletion != c.per {
				t.Fatalf("Clamp = %+v, want verdict %s rule %s per %d", d, c.verdict, c.rule, c.per)
			}
		})
	}
}

// TestClampEstimateFitsTheCap: the clamped worst case is admitted by Admit
// at exactly the cap it was sized for, and one more token would not be.
func TestClampEstimateFitsTheCap(t *testing.T) {
	t.Parallel()
	r := clampBase(usd("a", 1, 0.5, 1.1, false))
	d := Clamp(r)
	if d.Verdict != ClampAdmitClamped {
		t.Fatalf("Clamp = %+v", d)
	}
	if got := Admit(Request{Limits: []Limit{usd("a", 1, 0.5, d.EstimateUSD, false)}}); !got.Admitted {
		t.Fatalf("Admit at the clamped estimate %v refused: %+v", d.EstimateUSD, got)
	}
	over := d.EstimateUSD + 2*r.OutputUSDPerToken
	if got := Admit(Request{Limits: []Limit{usd("a", 1, 0.5, over, false)}}); got.Admitted {
		t.Fatalf("Admit two tokens past the clamp admitted")
	}
	if math.Abs(d.EstimateTokens-(400+399)) > 0 {
		t.Fatalf("token estimate = %v, want 799", d.EstimateTokens)
	}
}

// TestClampUsesTightestScope: with several caps the tightest headroom
// decides, in whichever unit binds, soft caps never constrain, and the
// output is divided across completions.
func TestClampUsesTightestScope(t *testing.T) {
	t.Parallel()
	r := clampBase(
		usd("key", 10, 0, 1.1, false),
		tok("member", 1000, 300, 1400, false), // 1000-300-400 = 300 tokens left
		usd("org", 1, 0.2, 1.1, false),        // 0.8-0.1 = 0.7 -> 699 tokens
		usd("team", 0.2, 0, 1.1, true),        // soft: ignored
	)
	d := Clamp(r)
	if d.Verdict != ClampAdmitClamped || d.PerCompletion != 299 || d.Binding != UnitTokens {
		t.Fatalf("Clamp = %+v, want 299 per completion bound by tokens", d)
	}
	r.Completions = 2
	d = Clamp(r)
	if d.PerCompletion != 149 || d.EstimateTokens != 400+298 {
		t.Fatalf("two completions: %+v, want 149 each", d)
	}
}

// TestClampFreeOutputUnderUSDCap: an output priced at zero is bounded only
// by the input under a USD cap.
func TestClampFreeOutputUnderUSDCap(t *testing.T) {
	t.Parallel()
	r := clampBase(usd("a", 1, 0.95, 1.1, false))
	r.OutputUSDPerToken = 0
	if d := Clamp(r); d.Rule != RuleClampBelowFloor || d.PerCompletion != -1 {
		t.Fatalf("input past the headroom: %+v, want refused", d)
	}
	r.Limits = []Limit{usd("a", 1, 0.5, 1.1, false)}
	if d := Clamp(r); d.Verdict != ClampAdmit {
		t.Fatalf("free output with room for the input: %+v, want no clamp", d)
	}
}

// TestSettleSweptRows is one case per settle rule a swept hold reaches: a
// late settle corrects the estimate already booked, a second sweep is a
// no-op, and a corrected hold frees no slot.
func TestSettleSweptRows(t *testing.T) {
	t.Parallel()
	swept := Hold{State: HoldSwept, Estimate: 10}
	cases := []struct {
		name string
		c    Close
		want Settlement
	}{
		{name: "a second reconcile is a no-op", c: Close{Outcome: OutcomeReconcile}, want: Settlement{Noop: true, Rule: RuleSweptReconcile}},
		{name: "a late settle below refunds", c: Close{Outcome: OutcomeSettle, Actual: 4}, want: Settlement{Booked: 4, Refund: 6, Corrects: true, Rule: RuleSettleWithin}},
		{name: "a late settle above books the overrun", c: Close{Outcome: OutcomeSettle, Actual: 12}, want: Settlement{Booked: 12, Overrun: 2, Corrects: true, Rule: RuleSettleOverrun}},
		{name: "a late settle with no actual keeps the estimate", c: Close{Outcome: OutcomeSettle, Actual: math.NaN()}, want: Settlement{Booked: 10, Corrects: true, Rule: RuleUnknownActual}},
		{name: "a late release refunds it all", c: Close{Outcome: OutcomeRelease}, want: Settlement{Refund: 10, Corrects: true, Rule: RuleReleaseRefunds}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := Settle(swept, c.c)
			if err != nil || got != c.want {
				t.Fatalf("Settle = (%+v, %v), want %+v", got, err, c.want)
			}
		})
	}
	if got, _ := Settle(Hold{State: "weird", Estimate: 1}, Close{Outcome: OutcomeSettle, Actual: 1}); !got.Noop {
		t.Fatalf("an unknown state is final: %+v", got)
	}
}
