package api

import (
	"fmt"
	"testing"
	"time"
)

// TestStaffDeviceLimiterKeepsThrottledNetworks: a spray of new networks past
// the tracked-key bound never resets a network that is still throttled (the
// old rule wiped the map). Buckets that have refilled are dropped, since a
// full bucket is the same as none, and when every tracked network is still
// spending a new one waits.
func TestStaffDeviceLimiterKeepsThrottledNetworks(t *testing.T) {
	var l staffDeviceLimiter
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	for range 3 {
		if !l.allow("victim", now) {
			t.Fatal("the burst was refused")
		}
	}
	if l.allow("victim", now) {
		t.Fatal("a fourth start inside the burst was allowed")
	}
	// Fill the table with networks that each spent a start.
	for i := range staffDeviceLimiterKeys - 1 {
		if !l.allow(fmt.Sprintf("spray-%d", i), now) {
			t.Fatalf("spray %d refused", i)
		}
	}
	// The table is full and nothing has refilled: a new network waits, and
	// the throttled one stays throttled.
	if l.allow("late", now) {
		t.Error("a new network was tracked past the bound")
	}
	if l.allow("victim", now) {
		t.Error("the throttled network was reset by the spray")
	}
	// A minute on, every bucket has refilled: they are dropped, and a new
	// network starts.
	later := now.Add(time.Minute)
	if !l.allow("late", later) {
		t.Error("a new network was refused after the buckets refilled")
	}
	if got := len(l.m); got > 2 {
		t.Errorf("tracked networks after the prune = %d, want the two still spending", got)
	}
}
