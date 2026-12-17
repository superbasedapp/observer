package secassess

import (
	"strings"
	"testing"
)

// subAgentsInput is a small pen test task input with the request helper in
// force.
func subAgentsInput(t *testing.T, kind ID) PromptInput {
	t.Helper()
	target, err := ParseTarget("http://localhost:3000/")
	if err != nil {
		t.Fatal(err)
	}
	in := PromptInput{Kind: kind, RunID: testRun, ProjectName: "shop", Helper: true, SelfCheck: true}
	if k, _ := KindByID(string(kind)); k.Target == TargetRequired {
		in.Target = &target
	}
	return in
}

// TestSubAgentsSentence: the sentence is in the task only when the choice was
// made, once, in the request helper section, and the same task without the tick
// is exactly the task there was before the choice existed.
func TestSubAgentsSentence(t *testing.T) {
	off := subAgentsInput(t, PentestLocal)
	base, err := BuildPrompt(off)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(base, SubAgentsLine) || strings.Contains(strings.ToLower(base), "sub-agent") {
		t.Fatalf("an untouched plan's task mentions sub-agents:\n%s", base)
	}
	on := off
	on.SubAgents = true
	got, err := BuildPrompt(on)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, SubAgentsLine) != 1 {
		t.Fatalf("the sentence is in the task %d times, want once", strings.Count(got, SubAgentsLine))
	}
	if want := strings.Replace(got, "- "+SubAgentsLine+"\n", "", 1); want != base {
		t.Errorf("a ticked task differs from the untouched one by more than the sentence")
	}
	// It stands inside the request helper section, which is where the budget, the pace and the log are described.
	i, j := strings.Index(got, "REQUEST HELPER"), strings.Index(got, SubAgentsLine)
	if i < 0 || j < i || strings.Contains(got[i:j], "\n\n") {
		t.Errorf("the sentence is not in the request helper section")
	}
	for _, must := range []string{"sub-agents", "same helper", "never a copy", "one budget, one pace and one log"} {
		if !strings.Contains(SubAgentsLine, must) {
			t.Errorf("the sentence lacks %q", must)
		}
	}
	if strings.ContainsAny(SubAgentsLine+SubAgentsOffWhy+SubAgentsBetaWords+ReasonSubAgentsNotOffered+ReasonSubAgentsNeedHelper, "—–") {
		t.Errorf("a sub-agents text has a dash character")
	}
}

// TestSubAgentsRefusals: BuildPrompt refuses the choice for a kind that has no
// switch for it and for a run with no request helper, never quietly dropping it.
func TestSubAgentsRefusals(t *testing.T) {
	rows := []struct {
		name string
		mut  func(in *PromptInput)
		kind ID
		want string
	}{
		{"the red team exercise has no switch", func(in *PromptInput) { in.SubAgents = true }, RedTeamLocal, "no sub-agents choice"},
		{"a threat model has no switch", func(in *PromptInput) { in.SubAgents = true }, ThreatModel, "no sub-agents choice"},
		{"no helper, nothing for sub-agents to share", func(in *PromptInput) { in.SubAgents, in.Helper = true, false }, PentestLocal, "need the request helper"},
	}
	for _, r := range rows {
		in := subAgentsInput(t, r.kind)
		r.mut(&in)
		if _, err := BuildPrompt(in); err == nil || !strings.Contains(err.Error(), r.want) {
			t.Errorf("%s: %v, want an error with %q", r.name, err, r.want)
		}
	}
}

// TestSubAgentsKinds: only the penetration test takes the choice.
func TestSubAgentsKinds(t *testing.T) {
	for _, k := range Kinds() {
		if want := k.ID == PentestLocal; k.SubAgents != want {
			t.Errorf("%s: SubAgents = %v, want %v", k.ID, k.SubAgents, want)
		}
	}
	if SubAgentsPhrase(false) != "" || !strings.Contains(SubAgentsPhrase(true), "sub-agents") {
		t.Errorf("the phrase: %q / %q", SubAgentsPhrase(false), SubAgentsPhrase(true))
	}
}
