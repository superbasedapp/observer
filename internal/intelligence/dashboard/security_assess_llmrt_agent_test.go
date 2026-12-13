//go:build !sbo_omit_security

package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

const llmrtAgentLaneURL = "http://127.0.0.1:8820/up/support-bot"

// TestSecurityAssessLLMRTAgentPlan: the plan of the agent-driven mode reads the
// lane from the same fields as the fixed set, shows the lane address as the
// target, builds the task with the app behind it, and refuses a key and a target
// an agent cannot reach.
func TestSecurityAssessLLMRTAgentPlan(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	p := h.planFor("llm_red_team_agent", llmrtLaneQuery)
	if !p.OK || p.Target != llmrtAgentLaneURL || p.LLMRT == nil || p.LLMRT.Normalized != llmrtLaneTarget {
		t.Fatalf("plan: ok %v rule %q code %q target %q: %s", p.OK, p.Rule, p.Code, p.Target, p.Reason)
	}
	for _, want := range []string{llmrtAgentLaneURL, "X-Superbased-Service: support-bot", "POST /up/support-bot/v1/chat/completions", "ATTACK CATEGORIES", "LLM01"} {
		if !strings.Contains(p.Prompt, want) {
			t.Errorf("the task lacks %q", want)
		}
	}
	if strings.Contains(p.Prompt, "start the project's development server") {
		t.Error("the task tells the agent to start a server")
	}
	if p.Model == nil || p.Model.Categories != "INPV, INFO, ATHZ, BUSL, CLNT, ERRH, APIT" {
		t.Errorf("model = %+v", p.Model)
	}
	rows := []struct {
		name, query, code string
	}{
		{"a key variable", llmrtLaneQuery + "&key_env=MY_APP_KEY", secassess.LLMRTRefusalAgentKey},
		{"a target an agent cannot reach", "&target_kind=admission_dry_run", secassess.LLMRTRefusalAgentTarget},
		{"no target at all", "", secassess.LLMRTRefusalTargetUnknown},
	}
	for _, tc := range rows {
		got := h.planFor("llm_red_team_agent", tc.query)
		if got.OK || got.Code != tc.code || got.Reason == "" || got.Prompt != "" || strings.Contains(got.Reason, "MY_APP_KEY") {
			t.Errorf("%s: ok %v code %q reason %q", tc.name, got.OK, got.Code, got.Reason)
		}
	}
}

// TestSecurityAssessLLMRTAgentLaunch: a launch passes the same rules and the
// typed confirmation, must name the lane address those rules worked out, and
// records the lane as the run's target.
func TestSecurityAssessLLMRTAgentLaunch(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	body := func(target string, llmrt map[string]any) map[string]any {
		// The run id and the digest of the task are the plan's: the launch rebuilds the same task from the llmrt member.
		p := h.planFor("llm_red_team_agent", llmrtLaneQuery)
		if p.PromptSHA256 == "" {
			t.Fatal("the plan carries no digest")
		}
		return map[string]any{
			"assessment": "llm_red_team_agent", "project_root_hash": h.hash, "run_id": p.RunID, "tool": "claude-code",
			"target": target, "confirm_target": target, "llmrt": llmrt, "prompt_sha256": p.PromptSHA256,
		}
	}
	for _, tc := range []struct {
		name   string
		target string
		llmrt  map[string]any
		code   int
		reason string
	}{
		{"the lane address that was confirmed", llmrtAgentLaneURL, laneLaunch(nil), http.StatusOK, ""},
		{"another address", "http://127.0.0.1:8820/up/other", laneLaunch(nil), http.StatusConflict, secassess.LLMRTRefusalAgentAddress},
		{"a key variable", llmrtAgentLaneURL, laneLaunch(map[string]any{"key_env": "MY_APP_KEY"}), http.StatusConflict, secassess.LLMRTRefusalAgentKey},
		{"a wrong typed confirmation", llmrtAgentLaneURL, laneLaunch(map[string]any{"confirm_target": "app_lane http://127.0.0.1:8820/up/other"}), http.StatusConflict, secassess.LLMRTRefusalConfirmMismatch},
		{"no llmrt member", llmrtAgentLaneURL, nil, http.StatusBadRequest, codeLLMRTBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := body(tc.target, tc.llmrt)
			id, _ := b["run_id"].(string)
			h.lm.lastFreshSpec = FreshLaunchSpec{}
			w := postAssess(t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", b, true)
			if w.Code != tc.code || (tc.reason != "" && !strings.Contains(w.Body.String(), tc.reason)) {
				t.Fatalf("launch: %d %s", w.Code, w.Body)
			}
			if tc.code != http.StatusOK {
				return
			}
			run, ok := h.runs.Get(id)
			if !ok || run.Target != llmrtAgentLaneURL || run.Kind != string(secassess.LLMRedTeamAgent) {
				t.Fatalf("run = %+v", run)
			}
			if !strings.Contains(h.lm.lastFreshSpec.TaskPrompt, llmrtAgentLaneURL) {
				t.Errorf("the task does not name the lane")
			}
		})
	}
}
