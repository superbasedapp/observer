//go:build !sbo_omit_security

package dashboard

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// TestSecurityAssessLauncherRefusalsNameWhyTheLauncherIsOff: a launch, a fix launch and a
// stop on a dashboard with no embedded-terminal launcher are refused in the words every
// other launcher refusal uses (noLauncherWords). When the process says why it has none,
// the sentence names that cause and where to change it; "open the dashboard the daemon
// serves" is not said to a person who is already on it.
func TestSecurityAssessLauncherRefusalsNameWhyTheLauncherIsOff(t *testing.T) {
	h := newRelaxHarness(t, "")
	held := secassesssvc.NewRunID()
	if _, err := h.runs.Record(secassesssvc.Run{ID: held, Kind: "pentest_local", Phase: secassesssvc.PhaseHeld, ProjectRootHash: h.hash}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.s.opts.LaunchManager = nil
	routes := []struct {
		name, path, verb string
		handler          http.HandlerFunc
		body             map[string]any
	}{
		{
			"launch", "/api/security/assessments/launch", "launch", h.s.handleSecurityAssessLaunch,
			map[string]any{"assessment": "threat_model", "project_root_hash": h.hash, "run_id": "3fa9c2d17b0e4a56", "tool": "claude-code"},
		},
		{
			"fix launch", fixTestPath, "launch", h.s.handleSecurityAssessFix,
			map[string]any{"run": held, "item": "T-1", "tool": "claude-code"},
		},
		{
			"stop", "/api/security/assessments/stop", "stop", h.s.handleSecurityAssessStop,
			map[string]any{"run": held},
		},
		{
			"second pass", "/api/security/assessments/second-pass", "second pass", h.s.handleSecurityAssessSecondPass,
			map[string]any{"run": held},
		},
	}
	for _, r := range routes {
		for _, c := range []struct {
			off  dashapi.LaunchOff
			want string
			open bool // the sentence sends the person to the daemon's dashboard
		}{
			{dashapi.LaunchOffUnknown, "this dashboard runs without the embedded-terminal launcher", true},
			{dashapi.LaunchOffSwitch, "dashboard launch is off on this machine", false},
			{dashapi.LaunchOffComponent, "needs the Terminals component", false},
			{dashapi.LaunchOffNotBuilt, "does not include terminals", false},
			{dashapi.LaunchOffNoPTY, "no terminal backend", false},
		} {
			h.s.opts.LaunchOff = c.off
			w := postAssess(t, r.handler, r.path, r.body, true)
			body := strings.TrimSpace(w.Body.String())
			if w.Code != http.StatusServiceUnavailable || body != h.s.noLauncherWords(r.verb) || !strings.HasPrefix(body, r.verb+" unavailable - ") {
				t.Errorf("%s with %q: %d %q", r.name, c.off, w.Code, body)
			}
			if !strings.Contains(body, c.want) {
				t.Errorf("%s with %q: %q does not say %q", r.name, c.off, body, c.want)
			}
			if got := strings.Contains(body, openDaemonDashboard); got != c.open {
				t.Errorf("%s with %q: sends the person to the daemon's dashboard = %v, want %v: %q", r.name, c.off, got, c.open, body)
			}
		}
	}
}
