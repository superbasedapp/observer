package main

import "testing"

// TestOrOnDashboardIn pins the build-aware advice helper both ways: the
// dashboard page follows the CLI step only in a build that has the node
// dashboard (headless plan phase 1).
func TestOrOnDashboardIn(t *testing.T) {
	if got, want := orOnDashboardIn(true, "Privacy page"), " (or on the dashboard's Privacy page)"; got != want {
		t.Errorf("with the dashboard: %q, want %q", got, want)
	}
	if got := orOnDashboardIn(false, "Privacy page"); got != "" {
		t.Errorf("without the dashboard: %q, want empty", got)
	}
}
