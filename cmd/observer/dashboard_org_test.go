//go:build !sbo_omit_ui_dashboard

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestDashboardOrgReads: the standalone dashboard wires the org client (and
// with it Messages, Requests and Privacy's sharing keys) exactly when org
// mode is on and this node is enrolled; a solo-local node stays nil.
func TestDashboardOrgReads(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cfg      config.OrgClientConfig
		enrolled bool
		want     bool
	}{
		{"org mode off", config.OrgClientConfig{Enabled: false, OrgServerURL: "https://org.example"}, true, false},
		{"enabled with a server URL", config.OrgClientConfig{Enabled: true, OrgServerURL: "https://org.example"}, false, true},
		{"enabled with a persisted enrolment row", config.OrgClientConfig{Enabled: true}, true, true},
		{"enabled, never enrolled", config.OrgClientConfig{Enabled: true}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dashboardOrgReads(tc.cfg, func() bool { return tc.enrolled }); got != tc.want {
				t.Errorf("dashboardOrgReads = %v, want %v", got, tc.want)
			}
		})
	}
}
