package report

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

func rep(n int, base time.Duration) Repeat {
	r := &load.Result{
		Repeat: n, Total: stats.NewHistogram(), TTFB: stats.NewHistogram(), TTFT: stats.NewHistogram(),
		Gap: stats.NewHistogram(), Skew: stats.NewHistogram(), Sent: 100, OK: 100, Valid: true, Errors: map[string]int{},
	}
	for i := 0; i < 100; i++ {
		v := int64(base) + int64(i)*int64(time.Microsecond)
		r.Total.Record(v)
		r.TTFT.Record(v)
		r.Skew.Record(int64(50 * time.Microsecond))
	}
	return Repeat{Result: r}
}

// Added latency pairs repeat r with baseline repeat r: a drifting host moves
// both, and the difference stays the gateway's own.
func TestAddedLatencyIsPairedByRepeat(t *testing.T) {
	c := Compute("A1", map[string][]Repeat{
		"direct": {rep(1, 1*time.Millisecond), rep(2, 5*time.Millisecond), rep(3, 9*time.Millisecond)},
		"gw":     {rep(3, 11*time.Millisecond), rep(1, 3*time.Millisecond), rep(2, 7*time.Millisecond)},
	}, "direct")
	if c.Baseline != "direct" || len(c.Targets) != 2 {
		t.Fatalf("%+v", c)
	}
	var gw TargetCell
	for _, tc := range c.Targets {
		if tc.Target == "gw" {
			gw = tc
		}
	}
	a := gw.AddedTotalMs["p50"]
	if a.Point < 1.99 || a.Point > 2.01 || a.Lo < 1.99 || a.Hi > 2.01 || a.N != 3 { // within the 0.1% bucket width
		t.Fatalf("added p50 %+v, want 2 ms in every pair", a)
	}
	if gw.TotalMs["p50"].N != 3 || gw.SuccessRate.Point != 1 || gw.ValidRepeats != 3 {
		t.Fatalf("%+v", gw)
	}
	for _, tc := range c.Targets {
		if tc.Target == "direct" && tc.AddedTotalMs != nil {
			t.Fatal("the baseline has no added latency")
		}
	}
}
