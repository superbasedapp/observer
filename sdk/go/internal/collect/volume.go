package collect

import (
	"container/list"
	"strconv"
)

// The volume rules' constants (contract rate_cap and dedup).
const (
	UnitsPerToken = 60000
	DedupWindowMS = 60000
	DedupMaxKeys  = 1024
	// ReserveDivisor: the reserve kept for ERROR and above is a fifth of
	// the burst.
	ReserveDivisor = 5
)

// ReserveTokens is the tokens kept for ERROR and above (contract
// rate_cap): a fifth of the burst (2 x rate), rounded down, raised to 1
// when the burst has room for it.
func ReserveTokens(rate int) int64 {
	burst := 2 * int64(rate)
	if burst < 2 {
		return 0
	}
	return max(1, burst/ReserveDivisor)
}

// Volume is the duplicate check and the rate cap of one collector: a token
// bucket in integer units (a token is 60000 units, the bucket holds two
// minutes of the rate and starts full) and one 60 s window per key, at most
// DedupMaxKeys of them. Times are milliseconds since the collector started.
// Not safe for concurrent use: the Engine holds its lock around it.
type Volume struct {
	rate, units, capacity, last int64
	reserve                     int64 // units a record below ERROR may not take
	windows                     map[string]*list.Element
	order                       *list.List // windows by start, oldest first
}

type dedupWindow struct {
	key   string
	start int64
}

// NewVolume is a full bucket for rate records per minute.
func NewVolume(rate int) *Volume {
	c := 2 * int64(rate) * UnitsPerToken
	return &Volume{
		rate: int64(rate), units: c, capacity: c, reserve: ReserveTokens(rate) * UnitsPerToken,
		windows: map[string]*list.Element{}, order: list.New(),
	}
}

// DedupKey is the duplicate check's key: scope, severity and template, and
// the trace id when the record is written while a sampled span is active
// (empty outside a trace or in an unsampled one).
func DedupKey(scope string, severity int, template, traceID string) string {
	key := scope + "\x1f" + strconv.Itoa(severity) + "\x1f" + template
	if traceID == "" {
		return key
	}
	return key + "\x1f" + traceID
}

// Duplicate reports whether key at t falls in its open window. Otherwise it
// opens a new window for key at t (forgetting the window that started first
// when DedupMaxKeys are tracked; of windows that started in the same
// millisecond, the one opened first) and returns false.
func (v *Volume) Duplicate(t int64, key string) bool {
	if el, ok := v.windows[key]; ok {
		w := el.Value.(*dedupWindow)
		if t-w.start < DedupWindowMS {
			return true
		}
		w.start = t
		v.order.MoveToBack(el)
		return false
	}
	if len(v.windows) >= DedupMaxKeys {
		if front := v.order.Front(); front != nil {
			delete(v.windows, front.Value.(*dedupWindow).key)
			v.order.Remove(front)
		}
	}
	v.windows[key] = v.order.PushBack(&dedupWindow{key: key, start: t})
	return false
}

// Take refills the bucket up to t and takes one token for a record of
// severity: false when there is none it may take. A record below ERROR
// never takes the bucket under the reserve; ERROR and above may spend it.
func (v *Volume) Take(t int64, severity int) bool {
	if t > v.last {
		v.units = min(v.capacity, v.units+(t-v.last)*v.rate)
		v.last = t
	}
	need := int64(UnitsPerToken)
	if severity < SeverityError {
		need += v.reserve
	}
	if v.units >= need {
		v.units -= UnitsPerToken
		return true
	}
	return false
}
