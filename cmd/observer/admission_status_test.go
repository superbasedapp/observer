package main

import (
	"strings"
	"testing"
)

// TestAdmissionStatusOffIsNotBroken (W1-UPKEEP, the L7 residual): with
// admission off the status reads no chain, so it says "not checked", never
// BROKEN; one case per row of admissionChainLabels.
func TestAdmissionStatusOffIsNotBroken(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		enabled bool
		info    obsAdmissionStatusInfo
		want    string
	}{
		{"admission off (the svc is nil: mode off, chain unread)", false, obsAdmissionStatusInfo{Mode: "off"}, "not checked (admission is off)"},
		{"enabled, policy did not compile", true, obsAdmissionStatusInfo{Mode: "off"}, "did not compile"},
		{"daemon enabled, local service off (chain unread)", true, obsAdmissionStatusInfo{Mode: "enforce", Enabled: true}, "local config, so this command read no chain"},
		{"enabled, chain intact", true, obsAdmissionStatusInfo{Mode: "observe", Enabled: true, ChainOK: true, ChainRows: 3, ChainChecked: true}, "ok"},
		{"enabled, chain diverged", true, obsAdmissionStatusInfo{Mode: "enforce", Enabled: true, ChainRows: 3, ChainChecked: true}, "BROKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := admissionChainLabel(tc.enabled, tc.info)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("label = %q, want %q", got, tc.want)
			}
			if (tc.want != "BROKEN") && strings.Contains(got, "BROKEN") {
				t.Fatalf("label = %q says BROKEN", got)
			}
		})
	}
	if n := len(admissionChainLabels); n != 5 {
		t.Fatalf("admissionChainLabels has %d rows; add a case for every row", n)
	}
}
