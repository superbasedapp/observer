package credits

import (
	"math"
	"time"
)

// usage.go: one usage record of a node's batch (POST /usage). A batch is
// taken whole or not at all by its number (SeqDecide), but a record that
// does not check out must never block the node's sequence: it is left out
// with a reason, and the rest of the batch is taken (CheckUsageRecord). A
// record for a month already closed is billed in the next month not closed
// yet, never dropped (BillingPeriod).

// UsageFacts are one usage record's fields.
type UsageFacts struct {
	Org     string
	Tier    string
	Minutes int
	// Window is the window's start, unix seconds.
	Window int64
	// Seconds are vCPU, GiB, hibernated GiB and suspended GiB seconds.
	Seconds [4]float64
}

// The bounds of a usage record.
const (
	// UsageAhead is how far past the server's clock a window may start
	// (clock skew between the node and the server).
	UsageAhead = time.Hour
	// MaxUnitsPerRecord bounds a record's seconds: at most this many vCPUs
	// (or GiB) running for the whole window.
	MaxUnitsPerRecord = 10000
)

// earliestUsageWindow is the first window usage credits takes (before the
// service existed nothing was metered).
var earliestUsageWindow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix()

// usageRule is one row of the record table: the first that matches refuses
// the record with its reason.
type usageRule struct {
	reason string
	match  func(u UsageFacts, now time.Time) bool
}

var usageRules = []usageRule{
	{"bad_org", func(u UsageFacts, _ time.Time) bool { return CheckOrg(u.Org) != nil }},
	{"bad_minutes", func(u UsageFacts, _ time.Time) bool { return u.Minutes < 1 || u.Minutes > 60 }},
	{"bad_tier", func(u UsageFacts, _ time.Time) bool { return len(u.Tier) > 64 }},
	{"bad_window", func(u UsageFacts, _ time.Time) bool { return u.Window < earliestUsageWindow }},
	{"future_window", func(u UsageFacts, now time.Time) bool { return u.Window > now.Add(UsageAhead).Unix() }},
	{"bad_seconds", func(u UsageFacts, _ time.Time) bool {
		for _, s := range u.Seconds {
			if s < 0 || math.IsNaN(s) || math.IsInf(s, 0) {
				return true
			}
		}
		return false
	}},
	{"seconds_out_of_bounds", func(u UsageFacts, _ time.Time) bool {
		limit := float64(u.Minutes) * 60 * MaxUnitsPerRecord
		for _, s := range u.Seconds {
			if s > limit {
				return true
			}
		}
		return false
	}},
}

// CheckUsageRecord returns why a record is left out of its batch, or "" to
// take it.
func CheckUsageRecord(u UsageFacts, now time.Time) string {
	for _, r := range usageRules {
		if r.match(u, now) {
			return r.reason
		}
	}
	return ""
}

// NextPeriod is the month after period ("" when period is not a month).
func NextPeriod(period string) string {
	_, end, err := PeriodBounds(period)
	if err != nil {
		return ""
	}
	return PeriodOf(end)
}

// BillingPeriod is the month a record of window is billed in: its own
// month (or current, for a window ahead of the server's clock), or, when
// closed(month) says the ref's month is already closed, the first later
// month not closed. The current month is skipped too when it is closed
// (round 3, item 1: a deletion that closed it and was then refused leaves
// the account in use, and its usage must still be billed); the result is
// then a later month, which the decision counts as this month's
// (Service.Position).
func BillingPeriod(window time.Time, current string, closed func(period string) bool) string {
	p := PeriodOf(window)
	if p > current {
		p = current
	}
	// Bounded: every month a ref closes is one it was in use, so the walk
	// never runs past a few months beyond current.
	for i := 0; i < 120 && closed(p); i++ {
		p = NextPeriod(p)
	}
	return p
}
