package autoroute

import (
	"math"
	"sort"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// NewSampleRepeat folds one arm's per-request samples (milliseconds, the
// successful requests only) of one repeat into an ArmRepeat with
// nearest-rank p50 and p99. sent counts every request the arm sent.
func NewSampleRepeat(arm string, repeat int, samplesMs []float64, sent int) ArmRepeat {
	s := append([]float64(nil), samplesMs...)
	sort.Float64s(s)
	return ArmRepeat{
		Arm: arm, Repeat: repeat, P50Ms: NearestRank(s, 50), P99Ms: NearestRank(s, 99),
		OK: len(s), Sent: sent, Valid: len(s) > 0,
	}
}

// ShiftRepeat is one repeat's mid-run shift: the upstream auto had chosen
// (From) has its first-byte delay raised, and auto keeps sending, one
// request at a time; Served is the upstream that answered each request
// after the raise ("" when no upstream could be named, e.g. an error).
type ShiftRepeat struct {
	Repeat        int      `json:"repeat"`
	From          string   `json:"from"`
	BaseDelayMs   float64  `json:"base_delay_ms"`
	RaisedDelayMs float64  `json:"raised_delay_ms"`
	Served        []string `json:"served"`
	SwitchAfter   int      `json:"switch_after"`
	To            string   `json:"to,omitempty"`
	Switched      bool     `json:"switched"`
	Reference     *int     `json:"ewma_reference,omitempty"`
}

// SwitchAfter is how many requests after the raise came before auto moved
// off from for good: the index of the first request of the first run of
// settleK consecutive requests served by an upstream other than from. to is
// the upstream that served that first request. ok is false when no such run
// exists in served (n is then len(served)). A request with no named
// upstream ("") breaks a run: an error is not a move.
func SwitchAfter(served []string, from string, settleK int) (n int, to string, ok bool) {
	if settleK < 1 {
		settleK = 1
	}
	run := 0
	for i, s := range served {
		if s == "" || s == from {
			run = 0
			continue
		}
		run++
		if run == settleK {
			start := i - settleK + 1
			return start, served[start], true
		}
	}
	return len(served), "", false
}

// EWMASwitchReference is the number of requests a latency objective that
// ranks on an exponentially weighted moving average of first-byte time
// (weight alpha per sample) keeps on an upstream whose first-byte time
// jumps from beforeMs to afterMs, when the best alternative's estimate is
// otherMs and only the chosen upstream receives samples: the smallest n
// with afterMs - (afterMs-beforeMs)*(1-alpha)^n > otherMs. It is 0 when
// beforeMs already exceeds otherMs and -1 when the objective never moves
// (afterMs <= otherMs, or alpha outside (0, 1]). It is a plumbing check for
// the D5 shift, computed from the configured delays, never a measured
// number.
func EWMASwitchReference(alpha, beforeMs, afterMs, otherMs float64) int {
	if alpha <= 0 || alpha > 1 || afterMs <= otherMs {
		return -1
	}
	if beforeMs > otherMs {
		return 0
	}
	for n := 1; n <= 10000; n++ {
		if afterMs-(afterMs-beforeMs)*math.Pow(1-alpha, float64(n)) > otherMs {
			return n
		}
	}
	return -1
}

// TTFTResult is one D5 cell.
type TTFTResult struct {
	Cell         string         `json:"cell"`
	AutoArm      string         `json:"auto_arm"`
	DirectArm    string         `json:"direct_arm"`
	Repeats      []ArmRepeat    `json:"repeats"`
	AutoP50Ms    Value          `json:"auto_ttft_p50_ms"`
	AutoP99Ms    Value          `json:"auto_ttft_p99_ms"`
	DirectP50Ms  Value          `json:"direct_ttft_p50_ms"`
	DirectP99Ms  Value          `json:"direct_ttft_p99_ms"`
	AddedP50Ms   *Value         `json:"added_ttft_p50_ms,omitempty"`
	AddedP99Ms   *Value         `json:"added_ttft_p99_ms,omitempty"`
	Shifts       []ShiftRepeat  `json:"shifts"`
	Switched     int            `json:"switched_repeats"`
	SwitchAfter  stats.Interval `json:"switch_after_requests"`
	ReferenceMed float64        `json:"ewma_reference_median,omitempty"`
	SettleK      int            `json:"settle_k"`
	Deviations   []string       `json:"deviations,omitempty"`
}

// ComputeTTFT builds one D5 cell from the per-repeat TTFT samples of both
// arms and the shift repeats.
func ComputeTTFT(cell, autoArm, directArm string, settleK int, reps []ArmRepeat, shifts []ShiftRepeat) TTFTResult {
	res := TTFTResult{Cell: cell, AutoArm: autoArm, DirectArm: directArm, Repeats: reps, Shifts: shifts, SettleK: settleK}
	var auto, direct []ArmRepeat
	repeats := map[int]bool{}
	for _, r := range reps {
		repeats[r.Repeat] = true
		switch r.Arm {
		case autoArm:
			auto = append(auto, r)
		case directArm:
			direct = append(direct, r)
		}
	}
	pick := func(rs []ArmRepeat, f func(ArmRepeat) float64) []float64 {
		var out []float64
		for _, r := range rs {
			if r.OK > 0 {
				out = append(out, f(r))
			}
		}
		return out
	}
	p50 := func(r ArmRepeat) float64 { return r.P50Ms }
	p99 := func(r ArmRepeat) float64 { return r.P99Ms }
	res.AutoP50Ms, res.AutoP99Ms = Mark(stats.MedianCI(pick(auto, p50))), Mark(stats.MedianCI(pick(auto, p99)))
	res.DirectP50Ms, res.DirectP99Ms = Mark(stats.MedianCI(pick(direct, p50))), Mark(stats.MedianCI(pick(direct, p99)))
	if a := Mark(PairedAdded(auto, direct, p50)); a.N > 0 {
		b := Mark(PairedAdded(auto, direct, p99))
		res.AddedP50Ms, res.AddedP99Ms = &a, &b
	}
	var after, refs []float64
	for _, s := range shifts {
		if s.Switched {
			res.Switched++
			after = append(after, float64(s.SwitchAfter))
		}
		if s.Reference != nil && *s.Reference >= 0 {
			refs = append(refs, float64(*s.Reference))
		}
	}
	res.SwitchAfter = stats.MedianCI(after)
	if len(refs) > 0 {
		res.ReferenceMed = stats.Median(refs)
	}
	if d := RepeatDeviation(len(repeats)); d != "" {
		res.Deviations = append(res.Deviations, d)
	}
	return res
}
