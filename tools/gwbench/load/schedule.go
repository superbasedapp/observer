package load

import (
	"math"
	"time"
)

// Arrival is the spacing of an open-loop schedule.
type Arrival string

// Arrival kinds.
const (
	Constant Arrival = "constant"
	Poisson  Arrival = "poisson"
)

// Schedule returns the send offsets for a run of length d at rate per
// second. It is computed before the run and never consults a response. A
// Poisson schedule draws exponential gaps from a seeded generator, so the
// same seed always gives the same schedule.
func Schedule(kind Arrival, rate float64, d time.Duration, seed uint64) []time.Duration {
	if rate <= 0 || d <= 0 {
		return nil
	}
	n := int(math.Ceil(rate * d.Seconds()))
	out := make([]time.Duration, 0, n)
	switch kind {
	case Poisson:
		x := seed | 1
		var t float64
		for {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
			u := (float64(x>>11) + 0.5) / (1 << 53) // (0,1)
			t += -math.Log(u) / rate
			if t >= d.Seconds() {
				return out
			}
			out = append(out, time.Duration(t*float64(time.Second)))
		}
	default:
		gap := float64(time.Second) / rate
		for i := 0; i < n; i++ {
			at := time.Duration(float64(i) * gap)
			if at >= d {
				break
			}
			out = append(out, at)
		}
		return out
	}
}
