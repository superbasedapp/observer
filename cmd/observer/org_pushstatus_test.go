package main

import (
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/store"
)

func TestEligibleAndHistoricalTotals(t *testing.T) {
	maxIDs := store.PushCursor{Sessions: 10, Actions: 100, APITurns: 20, TokenUsage: 30, GuardEvents: 5}
	counts := store.PushCursor{Sessions: 0, Actions: 10, APITurns: 0, TokenUsage: 0, GuardEvents: 0}
	if got := eligibleTotal(counts); got != 10 {
		t.Errorf("eligibleTotal = %d, want 10", got)
	}
	if got := historicalTotal(maxIDs); got != 165 {
		t.Errorf("historicalTotal = %d, want 165", got)
	}
}

func TestPushEligibilityReason(t *testing.T) {
	// eligible > 0 → no reason.
	if r := pushEligibilityReason(5, 100, nil); r != "" {
		t.Errorf("eligible>0 should give no reason, got %q", r)
	}
	// no history at all.
	if r := pushEligibilityReason(0, 0, nil); !strings.Contains(r, "no captured activity") {
		t.Errorf("zero-history reason = %q", r)
	}
	// history but no push yet → predates-enrolment.
	if r := pushEligibilityReason(0, 250, nil); !strings.Contains(r, "predate enrolment") {
		t.Errorf("predates-enrolment reason = %q", r)
	}
	// history + a prior push → up-to-date.
	lp := &store.PushLogEntry{PushedAt: "2026-06-25T10:00:00Z", Status: "ok"}
	if r := pushEligibilityReason(0, 250, lp); !strings.Contains(r, "up to date") {
		t.Errorf("up-to-date reason = %q", r)
	}
}

func TestNextAttempt(t *testing.T) {
	if got := nextAttempt(false, nil, 900); !strings.Contains(got, "not running") {
		t.Errorf("not-running = %q", got)
	}
	if got := nextAttempt(true, nil, 900); !strings.Contains(got, "no push yet") {
		t.Errorf("no-push = %q", got)
	}
	// The interval is a CEILING (review finding 7, 2026-12-02): the next
	// attempt is "by" last+interval, and every line names the activity rule
	// rather than promising a fixed gap.
	lp := &store.PushLogEntry{PushedAt: "2026-06-25T10:00:00Z"}
	got := nextAttempt(true, lp, 900)
	if !strings.HasPrefix(got, "by 2026-06-25T10:15:00Z at the latest") || !strings.Contains(got, "at most every 15s") {
		t.Errorf("next from last+interval = %q, want the ceiling time named as a latest bound", got)
	}
	// The form org_push_log actually stores (SQLite datetime('now'), UTC):
	// it used to fall through to the "~Ns after the last attempt" fallback.
	sqlite := &store.PushLogEntry{PushedAt: "2026-06-25 10:00:00"}
	if got := nextAttempt(true, sqlite, 900); !strings.HasPrefix(got, "by 2026-06-25T10:15:00Z at the latest") {
		t.Errorf("next from a SQLite stamp = %q, want the ceiling time", got)
	}
	// unparseable timestamp → graceful fallback, still a bound, not a cadence.
	bad := &store.PushLogEntry{PushedAt: "not-a-time"}
	got = nextAttempt(true, bad, 900)
	if !strings.Contains(got, "of the last attempt at the latest") || strings.Contains(got, "~") {
		t.Errorf("bad-timestamp fallback = %q", got)
	}
	if line := pushIntervalLine(600); !strings.HasPrefix(line, "600s ceiling") ||
		!strings.Contains(line, "3-10s after capture, at most every 15s") {
		t.Errorf("push interval line = %q, want the ceiling and the activity rule", line)
	}
}

// TestPushStampLocalNamesTheZone: the last-push stamp is SQLite UTC with no
// zone; every surface renders it in local time with the zone named.
func TestPushStampLocalNamesTheZone(t *testing.T) {
	ist := time.FixedZone("IST", 5*3600+1800)
	cases := []struct {
		in   string
		loc  *time.Location
		want string
	}{
		{"2026-10-03 04:59:07", ist, "2026-10-03 10:29 IST"},
		{"2026-10-03 04:59:07", time.UTC, "2026-10-03 04:59 UTC"},
		{"2026-10-03T04:59:07Z", ist, "2026-10-03T04:59:07Z"},
		{"", ist, ""},
		{"2026-10-03 04:59:07", nil, "2026-10-03 04:59:07"},
	}
	for _, c := range cases {
		if got := pushStampLocal(c.in, c.loc); got != c.want {
			t.Errorf("pushStampLocal(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
