package reserve

import (
	"testing"
	"time"
)

// TestWindowRules is one row per windowRules row (lane W2-BUDSCOPE, gap row
// A14), each bucketed in the cap's location: the instant is chosen so the
// location moves the key across the window's boundary where it can.
func TestWindowRules(t *testing.T) {
	t.Parallel()
	west := time.FixedZone("UTC-8", -8*3600)
	east := time.FixedZone("UTC+14", 14*3600)
	cases := []struct {
		name string
		w    Window
		at   time.Time
		loc  *time.Location
		want string
	}{
		{name: "daily", w: WindowDaily, at: time.Date(2026, 11, 1, 3, 30, 0, 0, time.UTC), loc: west, want: "2026-10-31"},
		{name: "monthly", w: WindowMonthly, at: time.Date(2026, 11, 1, 3, 30, 0, 0, time.UTC), loc: west, want: "2026-10"},
		{name: "live", w: WindowLive, at: time.Date(2026, 11, 1, 3, 30, 0, 0, time.UTC), loc: west, want: LiveKey},
		// Monday 2026-11-23 00:30 in UTC+14 is still Sunday 2026-11-22 in
		// UTC (ISO week 47); the cap's zone puts it in week 48.
		{name: "weekly", w: WindowWeekly, at: time.Date(2026, 11, 22, 10, 30, 0, 0, time.UTC), loc: east, want: "2026-W48"},
		// 2027-01-01 is a Friday: ISO week 53 of 2026.
		{name: "weekly ISO year", w: WindowWeekly, at: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), loc: time.UTC, want: "2026-W53"},
		{name: "weekly single digit", w: WindowWeekly, at: time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC), loc: nil, want: "2026-W02"},
		// 2026-10-01 03:30 UTC is still September (Q3) in UTC-8.
		{name: "quarterly", w: WindowQuarterly, at: time.Date(2026, 10, 1, 3, 30, 0, 0, time.UTC), loc: west, want: "2026-Q3"},
		{name: "quarterly Q4", w: WindowQuarterly, at: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), loc: west, want: "2026-Q4"},
		{name: "lifetime", w: WindowLifetime, at: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), loc: east, want: LifetimeKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, ok := WindowKey(c.at, c.w, c.loc)
			if !ok || got != c.want {
				t.Fatalf("WindowKey(%v, %s) = (%q, %v), want %q", c.at, c.w, got, ok, c.want)
			}
		})
	}
	// Every row of the table has a case above.
	covered := map[Window]bool{}
	for _, c := range cases {
		covered[c.w] = true
	}
	for _, r := range windowRules() {
		if !covered[r.window] {
			t.Errorf("windowRules row %q has no TestWindowRules case", r.window)
		}
	}
}
