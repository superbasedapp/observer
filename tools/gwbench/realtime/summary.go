package realtime

import "github.com/marmutapp/superbased-observer/tools/gwbench/stats"

// Dist is one measure's distribution, milliseconds.
type Dist struct {
	N   uint64  `json:"n"`
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

// dist summarizes a nanosecond histogram.
func dist(h *stats.Histogram) Dist {
	if h == nil || h.Count() == 0 {
		return Dist{}
	}
	ms := func(ns int64) float64 { return float64(ns) / 1e6 }
	return Dist{N: h.Count(), P50: ms(h.Percentile(50)), P95: ms(h.Percentile(95)), P99: ms(h.Percentile(99)), Max: ms(h.Max())}
}

// Summary is one path's result as the cell reports it.
type Summary struct {
	Target           string   `json:"target"`
	TTFA             Dist     `json:"ttfa"`
	AddedJitter      Dist     `json:"added_jitter"`
	BargeInLastAudio Dist     `json:"barge_in_last_audio"`
	BargeInMockSeen  Dist     `json:"barge_in_mock_seen"`
	AudioAfterCancel int      `json:"audio_after_cancel"`
	Turns            int      `json:"turns"`
	Failed           int      `json:"failed"`
	Errors           []string `json:"errors,omitempty"`
}

// Summarize reports r.
func Summarize(r Result) Summary {
	return Summary{
		Target: r.Target.Name, TTFA: dist(r.TTFA), AddedJitter: dist(r.AddedJitter),
		BargeInLastAudio: dist(r.BargeInLastAudio), BargeInMockSeen: dist(r.BargeInMockSeen),
		AudioAfterCancel: r.AudioAfterCancel, Turns: r.Turns, Failed: r.Failed, Errors: r.Errors,
	}
}

// Delta is a measure's percentiles on one path minus the baseline's.
type Delta struct {
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
}

func delta(a, base Dist) Delta {
	return Delta{P50: a.P50 - base.P50, P95: a.P95 - base.P95, P99: a.P99 - base.P99}
}

// Added is what a path adds over the baseline (the mock reached directly):
// the gateway-added figures of cell E1.
type Added struct {
	Target           string `json:"target"`
	Baseline         string `json:"baseline"`
	TTFA             Delta  `json:"ttfa"`
	Jitter           Delta  `json:"jitter"`
	BargeInLastAudio Delta  `json:"barge_in_last_audio"`
	BargeInMockSeen  Delta  `json:"barge_in_mock_seen"`
}

// Compare is s minus base, per measure and percentile.
func Compare(s, base Summary) Added {
	return Added{
		Target: s.Target, Baseline: base.Target,
		TTFA: delta(s.TTFA, base.TTFA), Jitter: delta(s.AddedJitter, base.AddedJitter),
		BargeInLastAudio: delta(s.BargeInLastAudio, base.BargeInLastAudio),
		BargeInMockSeen:  delta(s.BargeInMockSeen, base.BargeInMockSeen),
	}
}
