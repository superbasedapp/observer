package report

import (
	"sort"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
	"github.com/marmutapp/superbased-observer/tools/gwbench/sut"
)

// Repeat is one repeat file's content.
type Repeat struct {
	Result *load.Result `json:"result"`
	SUT    *sut.Usage   `json:"sut,omitempty"`
	Label  string       `json:"label,omitempty"`
}

// Percentiles reported for every latency.
var Percentiles = []float64{50, 90, 95, 99, 99.9}

// pkey names a percentile in JSON ("p99_9").
func pkey(p float64) string {
	if p == 99.9 {
		return "p99_9"
	}
	return "p" + itoa(int(p))
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// Metric is a median-over-repeats with its interval, in milliseconds for
// latencies.
type Metric = stats.Interval

// TargetCell is one target in one cell.
type TargetCell struct {
	Target         string            `json:"target"`
	Label          string            `json:"label,omitempty"`
	Repeats        int               `json:"repeats"`
	ValidRepeats   int               `json:"valid_repeats"`
	Invalid        []string          `json:"invalid,omitempty"`
	Deviations     []string          `json:"methodology_deviations,omitempty"`
	ClosedLoop     bool              `json:"closed_loop"`
	OfferedRPS     Metric            `json:"offered_rps"`
	SuccessRPS     Metric            `json:"success_rps"`
	SuccessRate    stats.Interval    `json:"success_rate_wilson"`
	Errors         map[string]int    `json:"errors"`
	TotalMs        map[string]Metric `json:"total_ms"`
	TTFBMs         map[string]Metric `json:"ttfb_ms"`
	TTFTMs         map[string]Metric `json:"ttft_ms"`
	MaxGapMs       map[string]Metric `json:"max_chunk_gap_ms,omitempty"`
	AddedTotalMs   map[string]Metric `json:"added_total_ms,omitempty"`
	AddedTTFTMs    map[string]Metric `json:"added_ttft_ms,omitempty"`
	SkewP99Ms      Metric            `json:"send_skew_p99_ms"`
	DriverCPUPct   Metric            `json:"driver_cpu_pct_of_one_core"`
	SUTCPUSecPer1k *Metric           `json:"sut_cpu_sec_per_1k,omitempty"`
	SUTMemPeakMB   *Metric           `json:"sut_mem_peak_mb,omitempty"`
	SUTMemStartMB  *Metric           `json:"sut_mem_start_mb,omitempty"`
	PromptTokens   int               `json:"prompt_tokens"`
	BodyBytes      int               `json:"body_bytes"`
	Stream         bool              `json:"stream"`
	Rate           float64           `json:"rate,omitempty"`
	Concurrency    int               `json:"concurrency,omitempty"`
	WarmupSec      float64           `json:"warmup_sec"`
	DurationSec    float64           `json:"duration_sec"`
}

// Cell is every target measured in one cell.
type Cell struct {
	Name     string       `json:"name"`
	Baseline string       `json:"baseline,omitempty"`
	Targets  []TargetCell `json:"targets"`
}

func ms(ns int64) float64 { return float64(ns) / float64(time.Millisecond) }

// Compute builds one cell from its repeats, grouped by target name, with
// added latency against baseline (when that target is present).
func Compute(name string, byTarget map[string][]Repeat, baseline string) Cell {
	c := Cell{Name: name}
	names := make([]string, 0, len(byTarget))
	for n := range byTarget {
		names = append(names, n)
	}
	sort.Strings(names)
	base, hasBase := byTarget[baseline]
	if hasBase {
		c.Baseline = baseline
	}
	for _, n := range names {
		reps := byTarget[n]
		sort.Slice(reps, func(i, j int) bool { return reps[i].Result.Repeat < reps[j].Result.Repeat })
		tc := TargetCell{
			Target: n, Repeats: len(reps), Errors: map[string]int{},
			TotalMs: map[string]Metric{}, TTFBMs: map[string]Metric{}, TTFTMs: map[string]Metric{}, MaxGapMs: map[string]Metric{},
		}
		var ok, sent int
		var offered, succ, skew, dcpu, cpuPer1k, memPeak, memStart []float64
		for _, r := range reps {
			res := r.Result
			if tc.Label == "" {
				tc.Label = r.Label
			}
			tc.PromptTokens, tc.BodyBytes, tc.Stream = res.PromptTokens, res.BodyBytes, res.Cell.Stream
			tc.Rate, tc.Concurrency, tc.ClosedLoop = res.Cell.Rate, res.Cell.Concurrency, res.ClosedLoop
			tc.WarmupSec, tc.DurationSec = res.Cell.Warmup.Seconds(), res.Cell.Duration.Seconds()
			tc.Deviations = res.Deviations
			if res.Valid {
				tc.ValidRepeats++
			} else {
				tc.Invalid = append(tc.Invalid, res.Invalid...)
			}
			ok += res.OK
			sent += res.Sent
			for k, v := range res.Errors {
				tc.Errors[k] += v
			}
			offered = append(offered, res.OfferedRPS)
			succ = append(succ, res.SuccessRPS)
			skew = append(skew, ms(res.Skew.Percentile(99)))
			dcpu = append(dcpu, res.DriverCPUPct)
			if r.SUT != nil && res.OK > 0 {
				cpuPer1k = append(cpuPer1k, r.SUT.CPUSec/float64(res.OK)*1000)
				memPeak = append(memPeak, r.SUT.MemPeakMB)
				memStart = append(memStart, r.SUT.MemStartMB)
			}
		}
		for _, p := range Percentiles {
			k := pkey(p)
			tc.TotalMs[k] = stats.MedianCI(perRepeat(reps, func(r *load.Result) *stats.Histogram { return r.Total }, p))
			tc.TTFBMs[k] = stats.MedianCI(perRepeat(reps, func(r *load.Result) *stats.Histogram { return r.TTFB }, p))
			tc.TTFTMs[k] = stats.MedianCI(perRepeat(reps, func(r *load.Result) *stats.Histogram { return r.TTFT }, p))
			if tc.Stream {
				tc.MaxGapMs[k] = stats.MedianCI(perRepeat(reps, func(r *load.Result) *stats.Histogram { return r.Gap }, p))
			}
		}
		if !tc.Stream {
			tc.MaxGapMs = nil
		}
		tc.OfferedRPS, tc.SuccessRPS = stats.MedianCI(offered), stats.MedianCI(succ)
		tc.SuccessRate = stats.Wilson(ok, sent, stats.Z95)
		tc.SkewP99Ms, tc.DriverCPUPct = stats.MedianCI(skew), stats.MedianCI(dcpu)
		if len(cpuPer1k) > 0 {
			a, b, m := stats.MedianCI(cpuPer1k), stats.MedianCI(memPeak), stats.MedianCI(memStart)
			tc.SUTCPUSecPer1k, tc.SUTMemPeakMB, tc.SUTMemStartMB = &a, &b, &m
		}
		if hasBase && n != baseline {
			tc.AddedTotalMs = added(reps, base, func(r *load.Result) *stats.Histogram { return r.Total })
			tc.AddedTTFTMs = added(reps, base, func(r *load.Result) *stats.Histogram { return r.TTFT })
		}
		c.Targets = append(c.Targets, tc)
	}
	return c
}

func perRepeat(reps []Repeat, h func(*load.Result) *stats.Histogram, p float64) []float64 {
	out := make([]float64, 0, len(reps))
	for _, r := range reps {
		if hh := h(r.Result); hh != nil && hh.Count() > 0 {
			out = append(out, ms(hh.Percentile(p)))
		}
	}
	return out
}

// added pairs repeat r of the target with repeat r of the baseline and takes
// the median (with interval) of the per-pair percentile differences.
func added(reps, base []Repeat, h func(*load.Result) *stats.Histogram) map[string]Metric {
	byRep := map[int]*load.Result{}
	for _, b := range base {
		byRep[b.Result.Repeat] = b.Result
	}
	out := map[string]Metric{}
	for _, p := range Percentiles {
		var d []float64
		for _, r := range reps {
			b, ok := byRep[r.Result.Repeat]
			if !ok || h(r.Result).Count() == 0 || h(b).Count() == 0 {
				continue
			}
			d = append(d, ms(h(r.Result).Percentile(p))-ms(h(b).Percentile(p)))
		}
		if len(d) > 0 {
			out[pkey(p)] = stats.MedianCI(d)
		}
	}
	return out
}
