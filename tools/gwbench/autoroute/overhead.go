package autoroute

import (
	"fmt"
	"math"
	"sort"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// MinRepeats is the plan's floor (rule 6). A run with fewer still runs and
// says so.
const MinRepeats = 5

// Value is an interval in milliseconds with its rule 16 mark: SubMs is set
// when the point estimate is under one millisecond, which a cloud session
// can only report as a regression signal.
type Value struct {
	stats.Interval
	SubMs bool `json:"sub_ms,omitempty"`
}

// Mark wraps an interval in milliseconds and sets SubMs.
func Mark(iv stats.Interval) Value {
	return Value{Interval: iv, SubMs: iv.N > 0 && math.Abs(iv.Point) < 1}
}

// ArmRepeat is one arm's measured repeat in one D4 cell (milliseconds).
type ArmRepeat struct {
	Arm           string   `json:"arm"`
	Repeat        int      `json:"repeat"`
	P50Ms         float64  `json:"p50_ms"`
	P99Ms         float64  `json:"p99_ms"`
	OK            int      `json:"ok"`
	Sent          int      `json:"sent"`
	Valid         bool     `json:"valid"`
	Invalid       []string `json:"invalid,omitempty"`
	DecisionP50Ms float64  `json:"decision_p50_ms,omitempty"`
	DecisionP99Ms float64  `json:"decision_p99_ms,omitempty"`
	DecisionN     int      `json:"decision_samples,omitempty"`
}

// SetDecision folds one repeat's decision-time samples (milliseconds, one
// per request) into the repeat's nearest-rank p50 and p99.
func (a *ArmRepeat) SetDecision(samples []float64) {
	if len(samples) == 0 {
		return
	}
	s := append([]float64(nil), samples...)
	sort.Float64s(s)
	a.DecisionP50Ms, a.DecisionP99Ms, a.DecisionN = NearestRank(s, 50), NearestRank(s, 99), len(s)
}

// NearestRank is the p-th (0..100) nearest-rank percentile of a SORTED
// slice: the same rule the harness's histograms use for latency samples.
func NearestRank(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	k := int(math.Ceil(p / 100 * float64(n)))
	if k < 1 {
		k = 1
	}
	if k > n {
		k = n
	}
	return sorted[k-1]
}

// ArmOverhead is one arm's D4 result.
type ArmOverhead struct {
	Arm           string         `json:"arm"`
	Repeats       int            `json:"repeats"`
	ValidRepeats  int            `json:"valid_repeats"`
	Invalid       []string       `json:"invalid,omitempty"`
	SuccessRate   stats.Interval `json:"success_rate_wilson"`
	P50Ms         Value          `json:"p50_ms"`
	P99Ms         Value          `json:"p99_ms"`
	AddedP50Ms    *Value         `json:"added_p50_ms,omitempty"`
	AddedP99Ms    *Value         `json:"added_p99_ms,omitempty"`
	DecisionP50Ms *Value         `json:"decision_p50_ms,omitempty"`
	DecisionP99Ms *Value         `json:"decision_p99_ms,omitempty"`
}

// OverheadResult is one D4 cell (one N).
type OverheadResult struct {
	Cell            string        `json:"cell"`
	N               int           `json:"n"`
	Baseline        string        `json:"baseline"`
	Arms            []ArmOverhead `json:"arms"`
	DecisionExposed bool          `json:"decision_exposed"`
	Measured        string        `json:"measured"`
	Deviations      []string      `json:"deviations,omitempty"`
}

// MeasuredText says what D4 measured: the decision time only when the
// gateway exposes it, end-to-end added latency always.
func MeasuredText(decisionExposed bool, header string) string {
	if decisionExposed {
		return fmt.Sprintf("the gateway's decision time, read from its %s response header, and the end-to-end added latency of each arm over the direct arm through the same gateway", header)
	}
	return "end-to-end added latency of each arm over the direct arm through the same gateway (the decision, the plan expansion and per-attempt bookkeeping together); the gateway does not expose its decision time in a response header, so the decision time alone is not measured"
}

// RepeatDeviation is the rule 6 note for a run with fewer than MinRepeats
// repeats, or "".
func RepeatDeviation(repeats int) string {
	if repeats < MinRepeats {
		return fmt.Sprintf("repeats %d < %d (rule 6)", repeats, MinRepeats)
	}
	return ""
}

// PairedAdded pairs repeat r of arm with repeat r of base (both with at
// least one success) and returns the median, with its 95% bootstrap
// interval, of the per-pair differences of pick (rule 2: proxied minus
// direct, per paired run).
func PairedAdded(arm, base []ArmRepeat, pick func(ArmRepeat) float64) stats.Interval {
	byRep := map[int]ArmRepeat{}
	for _, b := range base {
		if b.OK > 0 {
			byRep[b.Repeat] = b
		}
	}
	var d []float64
	for _, a := range arm {
		b, ok := byRep[a.Repeat]
		if !ok || a.OK == 0 {
			continue
		}
		d = append(d, pick(a)-pick(b))
	}
	return stats.MedianCI(d)
}

// ComputeOverhead builds one D4 cell from every arm's repeats. arms fixes
// the row order; baseline is the direct arm.
func ComputeOverhead(cell string, n int, arms []string, baseline, header string, reps []ArmRepeat) OverheadResult {
	byArm := map[string][]ArmRepeat{}
	repeats := map[int]bool{}
	for _, r := range reps {
		byArm[r.Arm] = append(byArm[r.Arm], r)
		repeats[r.Repeat] = true
	}
	res := OverheadResult{Cell: cell, N: n, Baseline: baseline}
	base := byArm[baseline]
	for _, name := range arms {
		rs := byArm[name]
		sort.Slice(rs, func(i, j int) bool { return rs[i].Repeat < rs[j].Repeat })
		ao := ArmOverhead{Arm: name, Repeats: len(rs)}
		var ok, sent int
		var p50, p99, d50, d99 []float64
		for _, r := range rs {
			if r.Valid {
				ao.ValidRepeats++
			} else {
				ao.Invalid = append(ao.Invalid, r.Invalid...)
			}
			ok += r.OK
			sent += r.Sent
			if r.OK > 0 {
				p50 = append(p50, r.P50Ms)
				p99 = append(p99, r.P99Ms)
			}
			if r.DecisionN > 0 {
				d50 = append(d50, r.DecisionP50Ms)
				d99 = append(d99, r.DecisionP99Ms)
			}
		}
		ao.SuccessRate = stats.Wilson(ok, sent, stats.Z95)
		ao.P50Ms, ao.P99Ms = Mark(stats.MedianCI(p50)), Mark(stats.MedianCI(p99))
		if name != baseline && len(base) > 0 {
			a50 := Mark(PairedAdded(rs, base, func(r ArmRepeat) float64 { return r.P50Ms }))
			a99 := Mark(PairedAdded(rs, base, func(r ArmRepeat) float64 { return r.P99Ms }))
			if a50.N > 0 {
				ao.AddedP50Ms, ao.AddedP99Ms = &a50, &a99
			}
		}
		if len(d50) > 0 {
			v50, v99 := Mark(stats.MedianCI(d50)), Mark(stats.MedianCI(d99))
			ao.DecisionP50Ms, ao.DecisionP99Ms = &v50, &v99
			res.DecisionExposed = true
		}
		res.Arms = append(res.Arms, ao)
	}
	res.Measured = MeasuredText(res.DecisionExposed, header)
	if d := RepeatDeviation(len(repeats)); d != "" {
		res.Deviations = append(res.Deviations, d)
	}
	return res
}
