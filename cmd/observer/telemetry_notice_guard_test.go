//go:build !sbo_omit_telemetry

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestTelemetryNoticeMarkerIsGuarded ties the guard's notice-record rows
// (internal/policy telemetryNoticeRules) to the marker this binary
// actually checks (fork-merge round 2, L1): an agent touching it, or
// making a directory of that name, is denied in enforce mode.
func TestTelemetryNoticeMarkerIsGuarded(t *testing.T) {
	for _, line := range []string{
		"touch ~/.observer/" + telemetryNoticeMarker,
		"mkdir -p ~/.observer/" + telemetryNoticeMarker,
	} {
		if rule, d := guardVerdict(t, line); rule != "R-165" || d != policy.DecisionDeny {
			t.Errorf("%s: %s/%v, want R-165 deny", line, rule, d)
		}
	}
}
