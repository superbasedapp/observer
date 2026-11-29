package autoroute

import (
	"math"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// rows makes n rows for one arm in one repeat, passes of them passing, each
// costing usd.
func rows(arm string, rep, n, passes int, usd float64, model string) []TaskRow {
	out := make([]TaskRow, n)
	for i := range out {
		out[i] = TaskRow{
			Repeat: rep, Arm: arm, TaskID: string(rune('a' + i%26)), Category: []string{"easy", "hard"}[i%2], Model: model,
			Status: 200, Pass: i < passes, Cost: Cost{InferenceUSD: usd, TotalUSD: usd, Attempts: 1},
		}
	}
	return out
}

func TestTotals(t *testing.T) {
	rs := append(rows("auto", 1, 10, 7, 0.5, "small"), rows("always-frontier", 1, 10, 9, 1, "frontier")...)
	rs = append(rs, rows("auto", 2, 10, 8, 0.25, "frontier")...)
	a := Totals("auto", rs)
	if a.Tasks != 20 || a.Passes != 15 || a.Models["small"] != 10 || a.Models["frontier"] != 10 {
		t.Fatalf("%+v", a)
	}
	if math.Abs(a.Cost.TotalUSD-7.5) > 1e-9 || math.Abs(a.USDPerSuccess-0.5) > 1e-9 || a.PerRepeatUSD[1] != 5 || a.PerRepeatUSD[2] != 2.5 {
		t.Fatalf("cost %+v per success %v per repeat %v", a.Cost, a.USDPerSuccess, a.PerRepeatUSD)
	}
	if w := stats.Wilson(15, 20, stats.Z95); a.Success != w {
		t.Fatalf("success %+v want %+v", a.Success, w)
	}
	if a.ByCategory["easy"].Tasks != 10 || a.ByCategory["hard"].Tasks != 10 {
		t.Fatalf("categories %+v", a.ByCategory)
	}
	if z := Totals("nobody", rs); z.Tasks != 0 || z.USDPerSuccess != 0 {
		t.Fatalf("empty arm %+v", z)
	}
}

// The Wilson interval the rule reads, pinned at known values (the same
// formula as tools/gwbench/stats, checked against internal/benchmark).
func TestWilsonKnownValues(t *testing.T) {
	for _, tc := range []struct {
		pass, n int
		lo, hi  float64
	}{
		{77, 100, 0.6785, 0.8416},
		{50, 100, 0.4038, 0.5962},
		{0, 10, 0, 0.2775},
		{10, 10, 0.7225, 1},
	} {
		w := stats.Wilson(tc.pass, tc.n, stats.Z95)
		if math.Abs(w.Lo-tc.lo) > 5e-4 || math.Abs(w.Hi-tc.hi) > 5e-4 {
			t.Errorf("Wilson(%d, %d) = [%.4f, %.4f], want [%.4f, %.4f]", tc.pass, tc.n, w.Lo, w.Hi, tc.lo, tc.hi)
		}
	}
}

func TestPassRule(t *testing.T) {
	frontier := Totals("always-frontier", rows("always-frontier", 1, 100, 77, 1, "frontier")) // 77% [0.678, 0.842], $100
	for _, tc := range []struct {
		name     string
		set      string
		auto     ArmTotals
		position string
		pass     bool
		t16      bool
		reason   string
	}{
		{"inside and 40% cheaper", "synthetic", Totals("auto", rows("auto", 1, 100, 74, 0.6, "small")), "inside", true, false, "not RouterArena"},
		{"inside and exactly 30% cheaper", "synthetic", Totals("auto", rows("auto", 1, 100, 70, 0.7, "small")), "inside", true, false, "30.0% lower"},
		{"inside but only 29% cheaper", "synthetic", Totals("auto", rows("auto", 1, 100, 76, 0.71, "small")), "inside", false, false, "29.0% lower"},
		{"below the interval", "synthetic", Totals("auto", rows("auto", 1, 100, 60, 0.2, "small")), "below", false, false, "below"},
		{"above the interval passes", "synthetic", Totals("auto", rows("auto", 1, 100, 95, 0.5, "small")), "above", true, false, "above"},
		{"routerarena is T16", RouterArenaName, Totals("auto", rows("auto", 1, 100, 74, 0.6, "small")), "inside", true, true, "auto success"},
	} {
		v := PassRule(tc.set, frontier, tc.auto)
		if v.SuccessPosition != tc.position || v.Pass != tc.pass || v.T16 != tc.t16 {
			t.Errorf("%s: %+v", tc.name, v)
		}
		if !strings.Contains(strings.Join(v.Reasons, " | "), tc.reason) {
			t.Errorf("%s: reasons %v lack %q", tc.name, v.Reasons, tc.reason)
		}
	}

	// An unpriced model refuses the verdict even when the numbers pass.
	auto := Totals("auto", rows("auto", 1, 100, 74, 0.1, "small"))
	auto.Cost.Unpriced = []string{"small"}
	if v := PassRule("synthetic", frontier, auto); v.Pass || v.Complete {
		t.Fatalf("incomplete: %+v", v)
	}
	// Frontier at $0: no reduction can be computed.
	free := Totals("always-frontier", rows("always-frontier", 1, 10, 9, 0, "frontier"))
	if v := PassRule("synthetic", free, Totals("auto", rows("auto", 1, 10, 9, 0, "small"))); v.Pass || v.CostOK {
		t.Fatalf("zero frontier: %+v", v)
	}
	// An arm with no task.
	if v := PassRule("synthetic", frontier, ArmTotals{}); v.Pass || v.SuccessPosition != "unknown" {
		t.Fatalf("empty auto: %+v", v)
	}
}

func TestPassRulePerRepeatReduction(t *testing.T) {
	var f, a []TaskRow
	for r := 1; r <= 5; r++ {
		f = append(f, rows("always-frontier", r, 10, 8, 1, "frontier")...)
		a = append(a, rows("auto", r, 10, 8, 0.5+0.02*float64(r), "small")...)
	}
	v := PassRule("synthetic", Totals("always-frontier", f), Totals("auto", a))
	if v.PerRepeatReduction.N != 5 || math.Abs(v.PerRepeatReduction.Point-0.44) > 1e-9 || math.Abs(v.CostReduction-0.44) > 1e-9 {
		t.Fatalf("%+v %v", v.PerRepeatReduction, v.CostReduction)
	}
	if !v.Pass {
		t.Fatalf("%+v", v)
	}
}
