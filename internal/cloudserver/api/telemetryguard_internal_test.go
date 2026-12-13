package api

import (
	"fmt"
	"testing"
	"time"
)

func TestGuardSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":               "203.0.113.7",
		"::ffff:203.0.113.7":        "203.0.113.7",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":           "2001:db8:1:3::/64",
		"not-an-ip":                 "not-an-ip",
	} {
		if got := guardSourceKey(in); got != want {
			t.Errorf("guardSourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTelemetryGuardBackoff(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	g := newTelemetryGuard(func() time.Time { return now })
	k := guardSourceKey("2001:db8:1:2::1")
	for i := 0; i < telemetryGuardFreeFailures; i++ {
		if lock, _ := g.fail(k); lock != 0 {
			t.Fatalf("free failure %d locked %v", i+1, lock)
		}
	}
	// Another address in the same /64 is the same source.
	if ok, _, _, _ := g.check(guardSourceKey("2001:db8:1:2::ffff")); !ok {
		t.Fatal("locked before the first paid failure")
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}
	for _, w := range want {
		if lock, _ := g.fail(guardSourceKey("2001:db8:1:2::ffff")); lock != w {
			t.Fatalf("lock = %v, want %v", lock, w)
		}
	}
	ok, wait, _, first := g.check(k)
	if ok || wait != 8*time.Second || !first {
		t.Fatalf("check = %v %v %v", ok, wait, first)
	}
	if _, _, _, first = g.check(k); first {
		t.Error("second refusal of one lockout logged again")
	}
	// Another /64 is untouched.
	if ok, _, _, _ := g.check(guardSourceKey("2001:db8:1:3::1")); !ok {
		t.Error("a neighbouring /64 was locked out")
	}
	// The cap.
	for i := 0; i < 40; i++ {
		g.fail(k)
	}
	if _, wait, _, _ := g.check(k); wait != telemetryGuardMax {
		t.Errorf("capped wait = %v, want %v", wait, telemetryGuardMax)
	}
	// A success ends the lockout but keeps the count: the next failure
	// locks again at once.
	g.succeed(k)
	if ok, _, _, _ := g.check(k); !ok {
		t.Fatal("still locked after a success")
	}
	if lock, _ := g.fail(k); lock == 0 {
		t.Error("a success reset the count")
	}
	// Failures decay: one per telemetryGuardDecay.
	now = now.Add(telemetryGuardMax)
	_, n := g.fail(k)
	now = now.Add(time.Duration(n) * telemetryGuardDecay)
	if lock, n := g.fail(k); lock != 0 || n != 1 {
		t.Errorf("after decay: lock %v n %d", lock, n)
	}
}

// TestTelemetryGuardSuccessDoesNotReset: valid requests between guesses do
// not buy more guesses.
func TestTelemetryGuardSuccessDoesNotReset(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	g := newTelemetryGuard(func() time.Time { return now })
	locked := false
	for i := 0; i < 3*telemetryGuardFreeFailures; i++ {
		if lock, _ := g.fail("s"); lock > 0 {
			locked = true
			break
		}
		g.succeed("s")
	}
	if !locked {
		t.Fatal("interleaved successes kept the source from ever locking")
	}
}

// TestTelemetryGuardBoundedTable: the table never grows past its bound,
// never drops a source that still counts, and puts new sources in one
// shared overflow count when full.
func TestTelemetryGuardBoundedTable(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	g := newTelemetryGuard(func() time.Time { return now })
	g.max = 50
	// A locked source.
	for i := 0; i <= telemetryGuardFreeFailures; i++ {
		g.fail("locked")
	}
	if ok, _, _, _ := g.check("locked"); ok {
		t.Fatal("source not locked")
	}
	// Fill the table with counting sources.
	for i := 0; g.size() < g.max; i++ {
		g.fail(fmt.Sprintf("s%d", i))
	}
	// A flood of new sources shares one overflow count and locks together.
	for i := 0; i <= telemetryGuardFreeFailures; i++ {
		g.fail(fmt.Sprintf("new%d", i))
	}
	if g.size() > g.max+1 {
		t.Fatalf("table grew to %d (bound %d)", g.size(), g.max)
	}
	if ok, _, _, _ := g.check("new-unseen"); ok {
		t.Error("a new source in a full table was let through while the overflow count is locked")
	}
	if ok, _, _, _ := g.check("locked"); ok {
		t.Error("the locked source was dropped from a full table")
	}
	if ok, _, _, _ := g.check("s1"); !ok {
		t.Error("a counting source with room was locked by the overflow")
	}
	// Once counts decay, failures prune the old end a few at a time.
	now = now.Add(time.Duration(2*telemetryGuardFreeFailures+2)*telemetryGuardDecay + telemetryGuardMax)
	before := g.size()
	g.fail("late")
	if after := g.size(); after >= before+1 || after < before-telemetryGuardPruneStep {
		t.Errorf("one failure pruned %d -> %d (step %d)", before, after, telemetryGuardPruneStep)
	}
}
