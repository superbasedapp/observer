package stats

import (
	"encoding/json"
	"math"
	"math/rand"
	"testing"
)

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

// Known values: computed with the reference implementation
// (internal/benchmark.Wilson) and by hand from the closed form.
func TestWilsonKnownValues(t *testing.T) {
	cases := []struct {
		passes, n int
		lo, hi    float64
	}{
		{8, 10, 0.4901625, 0.9433178},
		{0, 10, 0, 0.2775328},
		{10, 10, 0.7224672, 1},
		{50, 100, 0.4038315, 0.5961685},
		{1, 3, 0.0614919, 0.7923404},
	}
	for _, c := range cases {
		got := Wilson(c.passes, c.n, Z95)
		if !near(got.Lo, c.lo, 1e-6) || !near(got.Hi, c.hi, 1e-6) {
			t.Errorf("Wilson(%d,%d) = [%.7f, %.7f], want [%.7f, %.7f]", c.passes, c.n, got.Lo, got.Hi, c.lo, c.hi)
		}
	}
	if (Wilson(3, 0, Z95) != Interval{}) {
		t.Error("n=0 must give the zero interval")
	}
}

func TestQuantileMatchesReference(t *testing.T) {
	s := []float64{1, 2, 3, 4, 10}
	for _, c := range []struct{ p, want float64 }{{0, 1}, {25, 2}, {50, 3}, {90, 7.6}, {100, 10}, {2.5, 1.1}} {
		if got := Quantile(s, c.p); !near(got, c.want, 1e-9) {
			t.Errorf("Quantile(%v) = %v, want %v", c.p, got, c.want)
		}
	}
}

// The bootstrap distribution of the median of {1..5} puts P(median=1) =
// P(>=3 of 5 draws are 1) = 0.05792 > 2.5%, so the 95% interval is exactly
// [1, 5] (and symmetric for 5). That is a closed-form known value.
func TestBootstrapMedianKnownInterval(t *testing.T) {
	got := MedianCI([]float64{3, 1, 5, 2, 4})
	if got.Point != 3 || got.Lo != 1 || got.Hi != 5 || got.N != 5 {
		t.Fatalf("MedianCI = %+v, want point 3 in [1, 5]", got)
	}
}

func TestBootstrapDegenerateCases(t *testing.T) {
	if got := MedianCI([]float64{7}); got.Lo != 7 || got.Hi != 7 {
		t.Errorf("one sample: %+v", got)
	}
	if got := MedianCI([]float64{2, 2, 2, 2}); got.Lo != 2 || got.Hi != 2 {
		t.Errorf("constant samples: %+v", got)
	}
	if got := MedianCI(nil); (got != Interval{}) {
		t.Errorf("no samples: %+v", got)
	}
	a := MedianCI([]float64{1, 9, 4, 6, 2, 8})
	b := MedianCI([]float64{1, 9, 4, 6, 2, 8})
	if a != b {
		t.Error("the bootstrap must be deterministic")
	}
}

// For the mean of n normal draws the bootstrap interval half-width is close
// to 1.96 * s / sqrt(n).
func TestBootstrapMeanWidthMatchesNormalTheory(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	xs := make([]float64, 400)
	for i := range xs {
		xs[i] = 100 + 10*rng.NormFloat64()
	}
	ci := BootstrapCI(xs, Mean, 4000)
	m := Mean(xs)
	var ss float64
	for _, x := range xs {
		ss += (x - m) * (x - m)
	}
	se := math.Sqrt(ss/float64(len(xs)-1)) / math.Sqrt(float64(len(xs)))
	half := (ci.Hi - ci.Lo) / 2
	if math.Abs(half-Z95*se)/(Z95*se) > 0.1 {
		t.Errorf("half-width %v, normal theory %v", half, Z95*se)
	}
}

func TestHistogramBucketsAreThreeSignificantDigits(t *testing.T) {
	for _, v := range []int64{0, 1, 2047, 2048, 2049, 4095, 4096, 123456, 999999, 1e9, 3_600_000_000_000, math.MaxInt64 / 2} {
		i := bucketIndex(v)
		lo, hi := bucketBounds(i)
		if v < lo || v > hi {
			t.Fatalf("v=%d not in bucket %d [%d,%d]", v, i, lo, hi)
		}
		if v >= subBucketCount && float64(hi-lo+1)/float64(lo) > 1.0/1000 {
			t.Errorf("bucket width at %d is %d (> 0.1%% of %d)", v, hi-lo+1, lo)
		}
		if v < subBucketCount && lo != hi {
			t.Errorf("value %d below 2048 must be exact", v)
		}
	}
	// Buckets are contiguous and monotonic.
	prevHi := int64(-1)
	for i := 0; i < subBucketCount+5*subBucketHalf; i++ {
		lo, hi := bucketBounds(i)
		if lo != prevHi+1 {
			t.Fatalf("gap before bucket %d: lo %d prev hi %d", i, lo, prevHi)
		}
		if bucketIndex(lo) != i || bucketIndex(hi) != i {
			t.Fatalf("bucket %d does not round-trip", i)
		}
		prevHi = hi
	}
}

func TestHistogramNearestRankPercentiles(t *testing.T) {
	h := NewHistogram()
	for v := int64(1); v <= 100; v++ {
		h.Record(v)
	}
	for _, c := range []struct {
		p    float64
		want int64
	}{{0, 1}, {1, 1}, {50, 50}, {90, 90}, {99, 99}, {99.9, 100}, {100, 100}} {
		if got := h.Percentile(c.p); got != c.want {
			t.Errorf("p%v = %d, want %d", c.p, got, c.want)
		}
	}
	// Large values: 1,000 samples of 10.000 ms and one of 50 ms.
	g := NewHistogram()
	for i := 0; i < 1000; i++ {
		g.Record(10_000_000)
	}
	g.Record(50_000_000)
	p50 := g.Percentile(50)
	if p50 < 10_000_000 || float64(p50-10_000_000)/1e7 > 0.001 {
		t.Errorf("p50 = %d, want 10ms within 0.1%%", p50)
	}
	if g.Percentile(100) != 50_000_000 || g.Max() != 50_000_000 {
		t.Errorf("max = %d", g.Percentile(100))
	}
	if g.Percentile(99.95) != 50_000_000 {
		t.Errorf("p99.95 = %d, want the single slow sample", g.Percentile(99.95))
	}
}

func TestHistogramMergeAndJSONRoundTrip(t *testing.T) {
	a, b := NewHistogram(), NewHistogram()
	for i := int64(0); i < 500; i++ {
		a.Record(i * 1000)
		b.Record(i*1000 + 7)
	}
	a.Merge(b)
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	c := NewHistogram()
	if err := json.Unmarshal(raw, c); err != nil {
		t.Fatal(err)
	}
	for _, p := range []float64{0, 10, 50, 99, 100} {
		if a.Percentile(p) != c.Percentile(p) {
			t.Errorf("p%v differs after round trip", p)
		}
	}
	if c.Count() != 1000 || c.Min() != 0 || c.Max() != 499007 {
		t.Errorf("count/min/max = %d/%d/%d", c.Count(), c.Min(), c.Max())
	}
}
