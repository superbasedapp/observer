package secassess

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// The pack keys are the 2025 numbers and are shown under the run's edition by
// the risk they name: a 2026 run must never print LLM05 for improper output
// handling (it is LLM10 in the 2026 list).
func TestLLMRTCategoryLabelsFollowTheEdition(t *testing.T) {
	want2026 := map[string]string{
		LLMRTCatInjection: "LLM01:2026", LLMRTCatDisclosure: "LLM02:2026", LLMRTCatOutput: "LLM10:2026",
		LLMRTCatAgency: "LLM03:2026", LLMRTCatPrompt: "LLM08:2026",
	}
	for _, c := range LLMRTCategories {
		if got := standards.LLMLabel(standards.LLM2025, c.ID); got != c.ID+":2025" {
			t.Errorf("pack key %s is not an id of the 2025 list (%q)", c.ID, got)
		}
		if got := LLMRTCategoryLabel(c.ID, standards.LLM2026); got != want2026[c.ID] {
			t.Errorf("%s under 2026 reads %q, want %q", c.ID, got, want2026[c.ID])
		}
		// A run recorded without an edition reads as 2025.
		if got := LLMRTCategoryLabel(c.ID, ""); got != c.ID+":2025" {
			t.Errorf("%s with no edition reads %q, want %s:2025", c.ID, got, c.ID)
		}
	}
	if got := LLMRTCategoryLabel("control", standards.LLM2026); got != "control" {
		t.Errorf("a key the pack does not know is shown as it is, got %q", got)
	}
}

// The agent-driven red team asks the agent for the current edition's numbers.
func TestAgentRedTeamTableUsesTheCurrentEdition(t *testing.T) {
	want := map[string]string{"INPV": "LLM01", "INFO": "LLM08", "ATHZ": "LLM02", "BUSL": "LLM03", "CLNT": "LLM10", "ERRH": "", "APIT": ""}
	for _, c := range LLMRTAgentCategories {
		if c.OWASP != want[c.WSTG] {
			t.Errorf("%s carries %q, want %q", c.WSTG, c.OWASP, want[c.WSTG])
		}
	}
	var b strings.Builder
	writeLLMRTAgentBrief(&b)
	if !strings.Contains(b.String(), "from the 2026 list") || !strings.Contains(b.String(), "LLM01:2026 ...") {
		t.Error("the brief does not say which list the ids come from")
	}
}

// A threat model made under 2025 is compared with one under 2026 by the risk,
// not by the number.
func TestRetagLLMThreatsCarriesTheRisk(t *testing.T) {
	old := &ThreatModelDoc{Threats: []Threat{
		{ID: "t1", Framework: FrameworkOWASPLLM, Category: "LLM06"}, // excessive agency in 2025
		{ID: "t2", Framework: FrameworkOWASPLLM, Category: "LLM07"}, // system prompt leakage in 2025
		{ID: "t3", Framework: FrameworkSTRIDE, Category: "T"},
	}}
	got := RetagLLMThreats(old, "", standards.LLM2026)
	if got.Threats[0].Category != "LLM03" || got.Threats[1].Category != "LLM08" || got.Threats[2].Category != "T" {
		t.Errorf("retag: %+v", got.Threats)
	}
	if old.Threats[0].Category != "LLM06" {
		t.Error("the stored model was changed")
	}
	if RetagLLMThreats(old, standards.LLM2026, standards.LLM2026) != old {
		t.Error("the same edition should return the model as given")
	}
}
