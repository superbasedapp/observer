package reserve

import (
	"strconv"
	"time"
)

// Window is a cap's reset period.
type Window string

// The windows.
const (
	// WindowDaily resets at midnight in the cap's location.
	WindowDaily Window = "daily"
	// WindowMonthly resets on the first of the calendar month in the cap's
	// location.
	WindowMonthly Window = "monthly"
	// WindowLive never resets: it counts what is in flight now (a
	// concurrency cap goes up on a hold and down when the hold closes).
	WindowLive Window = "live"
	// WindowWeekly resets each ISO week (Monday start) in the cap's
	// location; its key is "YYYY-Www", the ISO week-numbering year and week.
	WindowWeekly Window = "weekly"
	// WindowQuarterly resets on the first of January, April, July and
	// October in the cap's location; its key is "YYYY-Qn".
	WindowQuarterly Window = "quarterly"
	// WindowLifetime never resets: its one key is LifetimeKey.
	WindowLifetime Window = "lifetime"
)

// LiveKey is the one bucket key of WindowLive.
const LiveKey = "live"

// LifetimeKey is the one bucket key of WindowLifetime.
const LifetimeKey = "lifetime"

// windowRule is one row of windowRules.
type windowRule struct {
	window Window
	key    func(time.Time) string
}

// windowRules key an instant per window. A function, not a package
// variable, so the table is never shared mutable state.
func windowRules() []windowRule {
	return []windowRule{
		{window: WindowDaily, key: func(t time.Time) string { return t.Format("2006-01-02") }},
		{window: WindowMonthly, key: func(t time.Time) string { return t.Format("2006-01") }},
		{window: WindowLive, key: func(time.Time) string { return LiveKey }},
		{window: WindowWeekly, key: isoWeekKey},
		{window: WindowQuarterly, key: func(t time.Time) string {
			return strconv.Itoa(t.Year()) + "-Q" + strconv.Itoa((int(t.Month())-1)/3+1)
		}},
		{window: WindowLifetime, key: func(time.Time) string { return LifetimeKey }},
	}
}

// isoWeekKey is t's ISO week as "YYYY-Www": the ISO week-numbering year
// (which differs from the calendar year around New Year) and the two-digit
// week.
func isoWeekKey(t time.Time) string {
	y, w := t.ISOWeek()
	ws := strconv.Itoa(w)
	if w < 10 {
		ws = "0" + ws
	}
	return strconv.Itoa(y) + "-W" + ws
}

// WindowKey returns the bucket key now falls in for window w, on the
// calendar of loc (nil is UTC), and false for a window outside the
// vocabulary. Both ledgers key a cap's counters with it, so the key a hold
// is STAMPED with and the key its cap is CHECKED against are the same
// computation.
func WindowKey(now time.Time, w Window, loc *time.Location) (string, bool) {
	if loc == nil {
		loc = time.UTC
	}
	for _, r := range windowRules() {
		if r.window == w {
			return r.key(now.In(loc)), true
		}
	}
	return "", false
}
