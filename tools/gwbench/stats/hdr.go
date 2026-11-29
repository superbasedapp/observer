package stats

import (
	"encoding/json"
	"errors"
	"math"
	"math/bits"
)

// subBucketBits sets the precision: values below 2^(subBucketBits+1) are kept
// exactly and every larger value lands in a bucket whose width is at most
// 1/2^subBucketBits of its lower bound (1/1024, under 0.1%), which is three
// significant decimal digits, the HdrHistogram convention.
const (
	subBucketBits  = 10
	subBucketHalf  = 1 << subBucketBits       // 1024
	subBucketCount = 2 * subBucketHalf        // 2048
	maxExponent    = 63 - (subBucketBits + 1) // enough for any int64
)

// Histogram is an HDR-style histogram of non-negative int64 values (the
// harness records nanoseconds). The zero value is not usable; use
// NewHistogram. It is not safe for concurrent use.
type Histogram struct {
	counts []uint64
	total  uint64
	min    int64
	max    int64
	sum    float64
}

// NewHistogram returns an empty histogram covering every non-negative int64.
func NewHistogram() *Histogram {
	return &Histogram{counts: make([]uint64, subBucketCount+maxExponent*subBucketHalf), min: math.MaxInt64}
}

// bucketIndex maps a value to its bucket. Values below 2048 map to themselves;
// above, the value is shifted right by e bits so it lands in [1024, 2047], and
// each exponent owns 1024 consecutive buckets.
func bucketIndex(v int64) int {
	if v < subBucketCount {
		return int(v)
	}
	e := bits.Len64(uint64(v)) - (subBucketBits + 1)
	return subBucketCount + (e-1)*subBucketHalf + int((v>>uint(e))-subBucketHalf)
}

// bucketBounds returns the lowest and highest value that map to index i.
func bucketBounds(i int) (lo, hi int64) {
	if i < subBucketCount {
		return int64(i), int64(i)
	}
	e := (i-subBucketCount)/subBucketHalf + 1
	m := int64((i-subBucketCount)%subBucketHalf + subBucketHalf)
	lo = m << uint(e)
	hi = lo + (int64(1) << uint(e)) - 1
	return lo, hi
}

// Record adds one value. A negative value is clamped to zero.
func (h *Histogram) Record(v int64) {
	if v < 0 {
		v = 0
	}
	h.counts[bucketIndex(v)]++
	h.total++
	h.sum += float64(v)
	if v < h.min {
		h.min = v
	}
	if v > h.max {
		h.max = v
	}
}

// Count is the number of recorded values.
func (h *Histogram) Count() uint64 { return h.total }

// Min is the smallest recorded value (exact), or 0 when empty.
func (h *Histogram) Min() int64 {
	if h.total == 0 {
		return 0
	}
	return h.min
}

// Max is the largest recorded value (exact), or 0 when empty.
func (h *Histogram) Max() int64 { return h.max }

// Mean is the exact arithmetic mean, or 0 when empty.
func (h *Histogram) Mean() float64 {
	if h.total == 0 {
		return 0
	}
	return h.sum / float64(h.total)
}

// Percentile is the nearest-rank percentile p (0 < p <= 100): the smallest
// recorded value v such that at least p% of values are <= v, reported as the
// highest value equivalent to v's bucket (the HdrHistogram convention), and
// never above the exact maximum. p <= 0 returns the exact minimum.
func (h *Histogram) Percentile(p float64) int64 {
	if h.total == 0 {
		return 0
	}
	if p <= 0 {
		return h.min
	}
	if p > 100 {
		p = 100
	}
	rank := uint64(math.Ceil(p / 100 * float64(h.total)))
	if rank < 1 {
		rank = 1
	}
	var cum uint64
	for i, c := range h.counts {
		if c == 0 {
			continue
		}
		cum += c
		if cum >= rank {
			_, hi := bucketBounds(i)
			if hi > h.max {
				hi = h.max
			}
			return hi
		}
	}
	return h.max
}

// Merge adds every count of o into h.
func (h *Histogram) Merge(o *Histogram) {
	for i, c := range o.counts {
		h.counts[i] += c
	}
	h.total += o.total
	h.sum += o.sum
	if o.total > 0 {
		if o.min < h.min {
			h.min = o.min
		}
		if o.max > h.max {
			h.max = o.max
		}
	}
}

// histogramJSON is the sparse on-disk form: [index, count] pairs.
type histogramJSON struct {
	Total   uint64     `json:"total"`
	Min     int64      `json:"min"`
	Max     int64      `json:"max"`
	Sum     float64    `json:"sum"`
	Buckets [][2]int64 `json:"buckets"`
}

// MarshalJSON writes the histogram sparsely (only non-empty buckets).
func (h *Histogram) MarshalJSON() ([]byte, error) {
	out := histogramJSON{Total: h.total, Min: h.Min(), Max: h.max, Sum: h.sum}
	for i, c := range h.counts {
		if c > 0 {
			out.Buckets = append(out.Buckets, [2]int64{int64(i), int64(c)})
		}
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads the sparse form written by MarshalJSON.
func (h *Histogram) UnmarshalJSON(b []byte) error {
	var in histogramJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*h = *NewHistogram()
	for _, bc := range in.Buckets {
		if bc[0] < 0 || int(bc[0]) >= len(h.counts) || bc[1] < 0 {
			return errors.New("stats: histogram bucket out of range")
		}
		h.counts[bc[0]] = uint64(bc[1])
	}
	h.total, h.sum, h.max = in.Total, in.Sum, in.Max
	if in.Total > 0 {
		h.min = in.Min
	}
	return nil
}
