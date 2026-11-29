package stats

import (
	"math"
	"math/rand"
	"sort"
)

// Z95 is the two-sided 95% normal quantile.
const Z95 = 1.959963984540054

// BootstrapSeed is the fixed seed every bootstrap uses, so a report is
// reproducible (the same seed as the reference, internal/benchmark).
const BootstrapSeed = 0x5EED

// DefaultBootstrapIters is the resample count the report uses.
const DefaultBootstrapIters = 10000

// Interval is a point estimate with a lower and an upper bound.
type Interval struct {
	Point float64 `json:"point"`
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
	N     int     `json:"n"`
}

// Wilson is the Wilson score interval for passes/n at width z. n <= 0 gives
// the zero interval. Same formula as the reference (internal/benchmark).
func Wilson(passes, n int, z float64) Interval {
	if n <= 0 {
		return Interval{}
	}
	p := float64(passes) / float64(n)
	nf := float64(n)
	z2 := z * z
	denom := 1 + z2/nf
	center := (p + z2/(2*nf)) / denom
	margin := (z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf))) / denom
	return Interval{Point: p, Lo: clamp01(center - margin), Hi: clamp01(center + margin), N: n}
}

func clamp01(x float64) float64 {
	switch {
	case x < 0:
		return 0
	case x > 1:
		return 1
	}
	return x
}

// Quantile is the p-th quantile (0..100) of a SORTED slice by linear
// interpolation between closest ranks (the reference's percentile). It is
// used for bootstrap distributions, not for latency samples (those use the
// histogram's nearest rank).
func Quantile(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	rank := (p / 100) * float64(n-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

// Median is the sample median (the 50th Quantile).
func Median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	return Quantile(s, 50)
}

// Mean is the arithmetic mean, or 0 for no samples.
func Mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	var s float64
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

// BootstrapCI is the percentile-bootstrap 95% interval of stat over the
// samples (one sample per repeat), with Point = stat(samples). It resamples
// with replacement iters times from a fixed seed. With fewer than two samples
// or iters <= 0 the interval collapses to the point.
func BootstrapCI(samples []float64, stat func([]float64) float64, iters int) Interval {
	n := len(samples)
	if n == 0 {
		return Interval{}
	}
	point := stat(samples)
	if n == 1 || iters <= 0 {
		return Interval{Point: point, Lo: point, Hi: point, N: n}
	}
	rng := rand.New(rand.NewSource(BootstrapSeed)) //nolint:gosec // deterministic resampling, not security
	boot := make([]float64, iters)
	buf := make([]float64, n)
	for i := range boot {
		for j := range buf {
			buf[j] = samples[rng.Intn(n)]
		}
		boot[i] = stat(buf)
	}
	sort.Float64s(boot)
	return Interval{Point: point, Lo: Quantile(boot, 2.5), Hi: Quantile(boot, 97.5), N: n}
}

// MedianCI is BootstrapCI of the median with the default resample count: the
// report's "median and 95% interval over repeats" (benchmark plan rule 6).
func MedianCI(samples []float64) Interval {
	return BootstrapCI(samples, Median, DefaultBootstrapIters)
}
