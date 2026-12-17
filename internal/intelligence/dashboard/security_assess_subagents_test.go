//go:build !sbo_omit_security

package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// TestSecurityAssessSubAgentsChoice: letting the agent use its own sub-agents
// (lane A7, step 2, beta) is a choice per run, off every time. An untouched plan
// has no sentence about it; a plan read with the choice has the one sentence once,
// and the launch only starts the task the person read; the run records the choice
// and the audit line says it; a kind without the switch and a run without the
// request helper are refused in words with a code of their own, and the kind hands
// the form its words (why it is off, what has not been tested, the confirmation).
func TestSecurityAssessSubAgentsChoice(t *testing.T) {
	h := newRelaxHarness(t, "")

	// 1. An untouched plan: off, no sentence, and the words for the form.
	off := h.plan("")
	if !off.OK || off.SubAgents || strings.Contains(off.Prompt, secassess.SubAgentsLine) {
		t.Fatalf("an untouched plan: ok=%v sub_agents=%v sentence in the prompt=%v (%s)", off.OK, off.SubAgents, strings.Contains(off.Prompt, secassess.SubAgentsLine), off.Reason)
	}
	k := off.Kind
	if !k.SubAgents || k.SubAgentsOffWhy != secassess.SubAgentsOffWhy || k.SubAgentsBeta != secassess.SubAgentsBetaWords || k.SubAgentsConfirm != secassess.SubAgentsConfirmWords {
		t.Errorf("the kind does not hand the form the switch and its words: %+v", k)
	}
	for _, w := range []string{k.SubAgentsOffWhy, k.SubAgentsBeta, k.SubAgentsConfirm} {
		if strings.Contains(w, "—") {
			t.Errorf("an em dash in %q", w)
		}
	}
	if !strings.Contains(k.SubAgentsOffWhy, "benchmark") || !strings.Contains(k.SubAgentsOffWhy, "has not been run") || !strings.Contains(k.SubAgentsBeta, "scripted stand-in agent") {
		t.Errorf("the words do not say why it is off and what is not tested: %q / %q", k.SubAgentsOffWhy, k.SubAgentsBeta)
	}

	// 2. A plan read with the choice: the sentence is in the prompt once, the
	// digest changes, and the plan says the choice is in force.
	on := h.plan("&sub_agents=yes")
	if !on.OK || !on.SubAgents || strings.Count(on.Prompt, secassess.SubAgentsLine) != 1 || on.PromptSHA256 == off.PromptSHA256 {
		t.Fatalf("a plan with the choice: ok=%v sub_agents=%v sentences=%d (%s)", on.OK, on.SubAgents, strings.Count(on.Prompt, secassess.SubAgentsLine), on.Reason)
	}
	t.Logf("PLAN untouched: sub_agents=%v, sentences in the prompt %d, prompt %d bytes", off.SubAgents, strings.Count(off.Prompt, secassess.SubAgentsLine), len(off.Prompt))
	t.Logf("PLAN ticked:    sub_agents=%v, sentences in the prompt %d, prompt %d bytes", on.SubAgents, strings.Count(on.Prompt, secassess.SubAgentsLine), len(on.Prompt))

	// 3. A launch that asks for the choice without having read a prompt that has
	// it is not started: the digest binds the choice to what the person read.
	h.lm.lastFreshSpec = FreshLaunchSpec{}
	w := postAssess(t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", h.launchBody(off.RunID, map[string]any{"prompt_sha256": off.PromptSHA256, "sub_agents": true}), true)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), codePlanChanged) || h.lm.lastFreshSpec.Tool != "" {
		t.Fatalf("a choice the person did not read: %d %s (terminal started: %q)", w.Code, w.Body, h.lm.lastFreshSpec.Tool)
	}

	// 4. The ticked launch starts the task that was read, records the choice and
	// says it in the audit line.
	id := on.RunID
	if code, out := h.launch(h.launchBody(id, map[string]any{"prompt_sha256": on.PromptSHA256, "sub_agents": true})); code != http.StatusOK || out["run_id"] != id {
		t.Fatalf("the ticked launch: %d %v", code, out)
	}
	run, ok := h.runs.Get(id)
	if !ok || !run.SubAgents {
		t.Fatalf("the stored run does not hold the choice: %+v (found %v)", run, ok)
	}
	if got := strings.Count(h.lm.lastFreshSpec.TaskPrompt, secassess.SubAgentsLine); got != 1 {
		t.Errorf("the task the agent got holds the sentence %d times, want 1", got)
	}
	// The launch audit row (written when a run is reported) says the choice in the
	// same words as it says every other choice, counts and words only.
	if d := securityAssessChoicesDetail(run); !strings.Contains(d, "sub_agents=yes") {
		t.Errorf("the audit line does not say the choice: %q", d)
	}
	if !h.runRow(id).SubAgents {
		t.Error("the run's row in the list does not carry the choice")
	}

	// 5. The same launch with no tick keeps it off, and the run says so.
	off2 := h.plan("")
	id2 := off2.RunID
	if code, out := h.launch(h.launchBody(id2, map[string]any{"prompt_sha256": off2.PromptSHA256})); code != http.StatusOK {
		t.Fatalf("the untouched launch: %d %v", code, out)
	}
	if r2, _ := h.runs.Get(id2); r2.SubAgents || strings.Contains(securityAssessChoicesDetail(r2), "sub_agents") || strings.Contains(h.lm.lastFreshSpec.TaskPrompt, secassess.SubAgentsLine) {
		t.Errorf("an untouched launch has the choice: run=%v sentence=%v", r2.SubAgents, strings.Contains(h.lm.lastFreshSpec.TaskPrompt, secassess.SubAgentsLine))
	}
	if h.runRow(id2).SubAgents {
		t.Error("an untouched run's row carries the choice")
	}
}

// TestSecurityAssessSubAgentsRefusals: the two refusals of the choice are
// answered in words with their own codes, and each has a fix row in the web
// table (security_assess_fixes_test.go reads both codes).
func TestSecurityAssessSubAgentsRefusals(t *testing.T) {
	h := newRelaxHarness(t, "")

	// A kind that has no switch: the threat model and the red team never take it.
	for _, kind := range []string{"threat_model", "red_team_local"} {
		p := h.planFor(kind, "&sub_agents=yes&target=http://localhost:3000/")
		if p.OK || p.Code != secassess.CodeSubAgentsNotOffered || p.Reason != secassess.ReasonSubAgentsNotOffered {
			t.Errorf("%s with the choice: ok=%v code=%q reason=%q", kind, p.OK, p.Code, p.Reason)
		}
		if p.Kind.SubAgents {
			t.Errorf("%s offers a switch it does not take", kind)
		}
	}

	// A run without the request helper: there is nothing that holds one budget, one
	// pace and one log for the sub-agents, so the choice is refused, and the same
	// plan without the choice still starts.
	h.setConfig("probe_helper = false\n")
	p := h.plan("&sub_agents=yes")
	if p.OK || p.Code != secassess.CodeSubAgentsNeedHelper || p.Reason != secassess.ReasonSubAgentsNeedHelper {
		t.Fatalf("the choice with the helper off: ok=%v code=%q reason=%q", p.OK, p.Code, p.Reason)
	}
	if q := h.plan(""); !q.OK {
		t.Fatalf("the plan without the choice must still start with the helper off: %q", q.Reason)
	}
	id := secassesssvc.NewRunID()
	h.lm.lastFreshSpec = FreshLaunchSpec{}
	code, out := h.launch(h.launchBody(id, map[string]any{"sub_agents": true}))
	if code == http.StatusOK || out["code"] != secassess.CodeSubAgentsNeedHelper || h.lm.lastFreshSpec.Tool != "" {
		t.Fatalf("a launch of the choice with the helper off: %d %v (terminal started: %q)", code, out, h.lm.lastFreshSpec.Tool)
	}
	if _, ok := h.runs.Get(id); ok {
		t.Error("a run was recorded for a launch that did not start")
	}
}
