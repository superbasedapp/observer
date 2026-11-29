//go:build !sbo_omit_security

package dashboard

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// TestHeldRunnerLaunchCardNamesNoHost: the confirm card of a held launch of an
// Observer-run kind (the LLM red team) leads with a sandbox line that says no
// agent and no box and what is sent, never "unsandboxed: runs on this machine
// with your access" with a warning; every body member is still shown, and a
// pen test body still reads as before.
func TestHeldRunnerLaunchCardNamesNoHost(t *testing.T) {
	row, ok := launchRouteFor("/api/security/assessments/launch")
	if !ok {
		t.Fatal("no assessments launch row")
	}
	const path = "/api/security/assessments/launch"
	detail := func(p dashapi.PendingLaunch, label string) (dashapi.PendingLaunchDetail, bool) {
		for _, d := range p.Details {
			if d.Label == label {
				return d, true
			}
		}
		return dashapi.PendingLaunchDetail{}, false
	}
	body := `{"assessment":"llm_red_team","project_root_hash":"h1","run_id":"20261127-ab12cd","llmrt":{"target":"app_lane","lane":"support-bot","confirm_target":"app_lane http://127.0.0.1:8820/up/support-bot"}}`
	p := heldSummary(row, path, []byte(body))
	if p.Details[0].Label != "sandbox" || p.Details[0].Warn || strings.Contains(p.Details[0].Value, "unsandboxed") || strings.Contains(p.Details[0].Value, "with your access") {
		t.Fatalf("first row = %+v", p.Details[0])
	}
	if !strings.Contains(p.Details[0].Value, "the run sends the requests itself") {
		t.Errorf("the line does not say who sends: %+v", p.Details[0])
	}
	for _, m := range []string{"assessment", "project_root_hash", "run_id", "llmrt"} {
		if _, ok := detail(p, m); !ok {
			t.Errorf("the card does not show the body member %q", m)
		}
	}
	// An agent kind is untouched: a pen test is sandboxed by its route, a threat model runs on the host.
	if pt := heldSummary(row, path, []byte(`{"assessment":"pentest_local","tool":"claude-code"}`)); pt.Details[0].Value != "sandboxed" {
		t.Errorf("pen test first row = %+v", pt.Details[0])
	}
	if tm := heldSummary(row, path, []byte(`{"assessment":"threat_model","tool":"claude-code"}`)); !strings.Contains(tm.Details[0].Value, "unsandboxed") || !tm.Details[0].Warn {
		t.Errorf("threat model first row = %+v", tm.Details[0])
	}
}
