package api

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// TestConnectTargetStateRules: one case per connectTargetStateRules row,
// plus each state the portal must not wait for (NEWORG round 2).
func TestConnectTargetStateRules(t *testing.T) {
	t.Parallel()
	prov := func(stage string) connectTargetFacts {
		return connectTargetFacts{member: true, status: platformcontract.StateProvisioning, stage: stage}
	}
	cases := []struct {
		name string
		f    connectTargetFacts
		want string
	}{
		{"active", connectTargetFacts{member: true, status: platformcontract.StateActive}, connectTargetActive},
		{"queued", prov("queued"), connectTargetProvisioning},
		{"creating", prov("creating"), connectTargetProvisioning},
		{"retrying", prov("retrying"), connectTargetProvisioning},
		{"waitlisted", prov("waitlisted"), connectTargetProvisioning},
		{"finishing", prov("finishing"), connectTargetProvisioning},
		{"parked create", prov("failed"), connectTargetUnavailable},
		{"unread create", prov("unknown"), connectTargetUnavailable},
		{"suspended", connectTargetFacts{member: true, status: platformcontract.StateSuspended}, connectTargetUnavailable},
		{"pending deletion", connectTargetFacts{member: true, status: platformcontract.StatePendingDeletion}, connectTargetUnavailable},
		{"not a member (removed, or the org is gone)", connectTargetFacts{}, connectTargetUnavailable},
	}
	for _, tc := range cases {
		if got := connectTargetStateOf(tc.f); got != tc.want {
			t.Errorf("%s: state = %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, stage := range connectTargetWaitStages {
		if !stageNamed(stage) {
			t.Errorf("wait stage %q is not a provisioningRules stage", stage)
		}
	}
}

// stageNamed reports whether provisioningRules has a row for stage.
func stageNamed(stage string) bool {
	for _, r := range provisioningRules {
		if r.stage == stage {
			return true
		}
	}
	return false
}
