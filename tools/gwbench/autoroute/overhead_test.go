package autoroute

import (
	"math"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestNearestRank(t *testing.T) {
	s := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	for _, tc := range []struct{ p, want float64 }{{50, 5}, {99, 10}, {90, 9}, {0, 1}, {100, 10}, {10, 1}, {11, 2}} {
		if got := NearestRank(s, tc.p); got != tc.want {
			t.Errorf("p%v = %v, want %v", tc.p, got, tc.want)
		}
	}
	if NearestRank(nil, 50) != 0 {
		t.Error("empty")
	}
}

func TestMarkSubMs(t *testing.T) {
	for _, tc := range []struct {
		iv   stats.Interval
		want bool
	}{
		{stats.Interval{Point: 0.4, N: 5}, true},
		{stats.Interval{Point: -0.2, N: 5}, true},
		{stats.Interval{Point: 1.0, N: 5}, false},
		{stats.Interval{Point: 3.2, N: 5}, false},
		{stats.Interval{}, false}, // no samples: nothing to mark
	} {
		if got := Mark(tc.iv).SubMs; got != tc.want {
			t.Errorf("Mark(%+v).SubMs = %v", tc.iv, got)
		}
	}
}

func TestPairedAddedPairsByRepeat(t *testing.T) {
	base := []ArmRepeat{{Repeat: 1, P50Ms: 10, OK: 1}, {Repeat: 2, P50Ms: 20, OK: 1}, {Repeat: 3, P50Ms: 30, OK: 1}, {Repeat: 4, P50Ms: 40, OK: 0}}
	arm := []ArmRepeat{
		{Repeat: 3, P50Ms: 33, OK: 1}, // +3
		{Repeat: 1, P50Ms: 11, OK: 1}, // +1
		{Repeat: 2, P50Ms: 22, OK: 1}, // +2
		{Repeat: 4, P50Ms: 99, OK: 1}, // base has no success: skipped
		{Repeat: 5, P50Ms: 99, OK: 1}, // no base repeat: skipped
	}
	iv := PairedAdded(arm, base, func(r ArmRepeat) float64 { return r.P50Ms })
	if iv.N != 3 || !near(iv.Point, 2) || iv.Lo < 1 || iv.Hi > 3 {
		t.Fatalf("%+v", iv)
	}
	if iv := PairedAdded(nil, base, func(r ArmRepeat) float64 { return r.P50Ms }); iv.N != 0 {
		t.Fatalf("no arm: %+v", iv)
	}
}

func TestComputeOverhead(t *testing.T) {
	var reps []ArmRepeat
	for r := 1; r <= 5; r++ {
		reps = append(reps,
			ArmRepeat{Arm: "direct", Repeat: r, P50Ms: 2, P99Ms: 5, OK: 100, Sent: 100, Valid: true},
			ArmRepeat{Arm: "group", Repeat: r, P50Ms: 2.3, P99Ms: 6, OK: 100, Sent: 100, Valid: true},
			ArmRepeat{Arm: "auto", Repeat: r, P50Ms: 4, P99Ms: 9, OK: 99, Sent: 100, Valid: r != 3, Invalid: map[bool][]string{true: {"skew"}}[r == 3]},
		)
	}
	res := ComputeOverhead("D4-n4", 4, []string{"direct", "group", "auto"}, "direct", "", reps)
	if res.DecisionExposed || !strings.Contains(res.Measured, "does not expose") || len(res.Deviations) != 0 {
		t.Fatalf("%+v", res)
	}
	if len(res.Arms) != 3 || res.Arms[0].Arm != "direct" || res.Arms[0].AddedP50Ms != nil {
		t.Fatalf("baseline row: %+v", res.Arms[0])
	}
	g, a := res.Arms[1], res.Arms[2]
	if g.AddedP50Ms == nil || !near(g.AddedP50Ms.Point, 0.3) || !g.AddedP50Ms.SubMs || near(g.AddedP99Ms.Point, 0) {
		t.Fatalf("group: %+v %+v", g.AddedP50Ms, g.AddedP99Ms)
	}
	if !near(a.AddedP50Ms.Point, 2) || a.AddedP50Ms.SubMs || !near(a.AddedP99Ms.Point, 4) || a.ValidRepeats != 4 || len(a.Invalid) != 1 {
		t.Fatalf("auto: %+v", a)
	}
	if a.SuccessRate.N != 500 || !near(a.SuccessRate.Point, 0.99) {
		t.Fatalf("auto success %+v", a.SuccessRate)
	}

	// Decision time exposed on some arms, and a short run.
	short := []ArmRepeat{{Arm: "direct", Repeat: 1, P50Ms: 1, OK: 1, Sent: 1}, {Arm: "auto", Repeat: 1, P50Ms: 1.5, OK: 1, Sent: 1}}
	short[1].SetDecision([]float64{0.05, 0.04, 0.2, 0.03})
	res = ComputeOverhead("D4-n2", 2, []string{"direct", "auto"}, "direct", "Server-Timing", short)
	if !res.DecisionExposed || !strings.Contains(res.Measured, "Server-Timing") {
		t.Fatalf("%+v", res)
	}
	if d := res.Arms[1].DecisionP50Ms; d == nil || !near(d.Point, 0.04) || !d.SubMs {
		t.Fatalf("decision %+v", d)
	}
	if !near(res.Arms[1].DecisionP99Ms.Point, 0.2) {
		t.Fatalf("decision p99 %+v", res.Arms[1].DecisionP99Ms)
	}
	if len(res.Deviations) != 1 || !strings.Contains(res.Deviations[0], "repeats 1 < 5") {
		t.Fatalf("deviations %v", res.Deviations)
	}
}
