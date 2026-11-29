package reserve

import (
	"math"
	"testing"
)

// TestThresholdRules has one row per rule of thresholdRules, plus the
// boundaries of the reached rule.
func TestThresholdRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		a    ThresholdAmount
		pct  int64
		rule string
	}{
		{name: "no cap", a: ThresholdAmount{Committed: 500, Cap: 0}, pct: 80, rule: RuleThresholdNoCap},
		{name: "negative cap", a: ThresholdAmount{Committed: 500, Cap: -1}, pct: 80, rule: RuleThresholdNoCap},
		{name: "zero percent", a: ThresholdAmount{Committed: 0, Cap: 100}, pct: 0, rule: RuleThresholdBadPercent},
		{name: "negative percent", a: ThresholdAmount{Committed: 50, Cap: 100}, pct: -5, rule: RuleThresholdBadPercent},
		{name: "nothing committed", a: ThresholdAmount{Committed: 0, Cap: 100}, pct: 80, rule: RuleThresholdNothingCommitted},
		{name: "negative committed", a: ThresholdAmount{Committed: -10, Cap: 100}, pct: 80, rule: RuleThresholdNothingCommitted},
		{name: "exactly at the threshold", a: ThresholdAmount{Committed: 80, Cap: 100}, pct: 80, rule: RuleThresholdReached},
		{name: "past the cap", a: ThresholdAmount{Committed: 150, Cap: 100}, pct: 100, rule: RuleThresholdReached},
		{name: "exact in integers, not in floats", a: ThresholdAmount{Committed: 95_000_000, Cap: 100_000_000}, pct: 95, rule: RuleThresholdReached},
		{name: "no overflow at the top of int64", a: ThresholdAmount{Committed: math.MaxInt64, Cap: math.MaxInt64}, pct: 100, rule: RuleThresholdReached},
		{name: "no overflow below", a: ThresholdAmount{Committed: math.MaxInt64 - 1, Cap: math.MaxInt64}, pct: 100, rule: RuleThresholdBelow},
		{name: "one short", a: ThresholdAmount{Committed: 79, Cap: 100}, pct: 80, rule: RuleThresholdBelow},
		{name: "a fraction short", a: ThresholdAmount{Committed: 949_999, Cap: 1_000_000}, pct: 95, rule: RuleThresholdBelow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := thresholdRuleFor(c.a, c.pct)
			if r.name != c.rule {
				t.Fatalf("rule = %q, want %q", r.name, c.rule)
			}
			if got, want := ThresholdReached(c.a, c.pct), c.rule == RuleThresholdReached; got != want {
				t.Fatalf("ThresholdReached = %v, want %v", got, want)
			}
		})
	}
}

// TestFirstThresholdReached: the first amount in the caller's order that
// reached the percentage is named, uncapped units are passed over, and none
// reached is false.
func TestFirstThresholdReached(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		amounts []ThresholdAmount
		pct     int64
		want    int
		ok      bool
	}{
		{name: "none", pct: 80, want: -1},
		{name: "first reached", amounts: []ThresholdAmount{{Committed: 90, Cap: 100}, {Committed: 100, Cap: 100}}, pct: 80, want: 0, ok: true},
		{name: "second reached", amounts: []ThresholdAmount{{Committed: 10, Cap: 100}, {Committed: 9, Cap: 10}}, pct: 80, want: 1, ok: true},
		{name: "uncapped skipped", amounts: []ThresholdAmount{{Committed: 1000, Cap: 0}, {Committed: 96, Cap: 100}}, pct: 95, want: 1, ok: true},
		{name: "nothing reached", amounts: []ThresholdAmount{{Committed: 10, Cap: 100}, {Committed: 1, Cap: 10}}, pct: 80, want: -1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			i, ok := FirstThresholdReached(c.amounts, c.pct)
			if i != c.want || ok != c.ok {
				t.Fatalf("FirstThresholdReached = (%d, %v), want (%d, %v)", i, ok, c.want, c.ok)
			}
		})
	}
}
