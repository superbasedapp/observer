//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
)

// fakeUpgradeTrials serves stored trials only.
type fakeUpgradeTrials struct {
	trials map[string]dashapi.UpgradeTrial
}

func (f fakeUpgradeTrials) Plan(context.Context, string, secupgrade.Finding, string) (dashapi.UpgradeTrialPlan, error) {
	return dashapi.UpgradeTrialPlan{}, nil
}

func (f fakeUpgradeTrials) Lookup(context.Context, string, secupgrade.Finding) (dashapi.UpgradeTrialPlan, error) {
	return dashapi.UpgradeTrialPlan{}, dashapi.ErrUpgradeTrialUnavailable
}

func (f fakeUpgradeTrials) StartRun(context.Context, dashapi.UpgradeTrialRequest) (dashapi.UpgradeTrial, error) {
	return dashapi.UpgradeTrial{}, dashapi.ErrUpgradeTrialUnavailable
}

func (f fakeUpgradeTrials) Trial(id string) (dashapi.UpgradeTrial, bool) {
	t, ok := f.trials[id]
	return t, ok
}

func (f fakeUpgradeTrials) Recent(int) []dashapi.UpgradeTrial { return nil }

// TestSecurityFixUpgradeHandOff: a finished trial of the finding that broke
// hands its version change and failing output to the fix task, the same
// text in the plan the person reads and in the prompt the agent gets; a
// trial that did not break, or of another finding, is refused.
func TestSecurityFixUpgradeHandOff(t *testing.T) {
	s, root := newTestServer(t)
	lm := &fakeLaunchManager{}
	s.opts.LaunchManager = lm
	hash, ids := seedFixFindings(t, s, root)
	// The failing lines are the end-to-end run's own (jinja2 3.0.3 to 3.1.6).
	failing := "ImportError: cannot import name 'Markup' from 'jinja2'\nFAILED (errors=1)"
	broke := dashapi.UpgradeTrial{
		ID: "broke1", FindingID: ids[0], State: "done",
		Finding: secupgrade.Finding{Ecosystem: "PyPI", Name: "jinja2", Version: "3.0.3", Suggested: "3.1.6"},
		Branch:  "refs/observer/sandbox/broke1", FailedOutput: failing,
		Verdict: secupgrade.Verdict{Code: secupgrade.ResultBroke},
		Steps: []dashapi.UpgradeTrialStep{{
			Outcome: secupgrade.Outcome{Phase: secupgrade.PhaseAfter, Kind: secupgrade.KindTest, Ran: true, ExitCode: 1},
			Command: ".venv/bin/python -m unittest discover -q",
		}},
	}
	same := broke
	same.ID, same.Verdict = "same1", secupgrade.Verdict{Code: secupgrade.ResultSame}
	s.opts.UpgradeTrials = fakeUpgradeTrials{trials: map[string]dashapi.UpgradeTrial{"broke1": broke, "same1": same}}

	want := []string{"jinja2", "3.1.6", "refs/observer/sandbox/broke1", "unittest discover", "cannot import name 'Markup'", "BEGIN FAILING OUTPUT"}
	p := getFixPlan(t, s, "finding="+ids[0]+"&upgrade_trial=broke1")
	if len(p.Projects) != 1 {
		t.Fatalf("plan = %+v", p)
	}
	for _, w := range want {
		if !strings.Contains(p.Projects[0].Prompt, w) {
			t.Errorf("plan prompt lacks %q", w)
		}
	}
	w := postFixLaunch(t, s, map[string]any{"finding": ids[0], "upgrade_trial": "broke1", "project_root_hash": hash, "tool": "claude-code"}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", w.Code, w.Body)
	}
	if lm.lastFreshSpec.TaskPrompt != p.Projects[0].Prompt {
		t.Errorf("the launched prompt differs from the plan's:\n%s\n---\n%s", lm.lastFreshSpec.TaskPrompt, p.Projects[0].Prompt)
	}

	for _, q := range []string{"finding=" + ids[0] + "&upgrade_trial=same1", "finding=" + ids[1] + "&upgrade_trial=broke1", "finding=" + ids[0] + "&upgrade_trial=nope"} {
		rec := httptest.NewRecorder()
		s.handleSecurityFixPlan(rec, httptest.NewRequest(http.MethodGet, "/api/security/fix/plan?"+q, nil))
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: %d, want 409", q, rec.Code)
		}
	}
}
