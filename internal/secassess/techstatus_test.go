package secassess

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// TestStatusOfRows: one row of the decision table per case. What Observer saw
// itself outranks an agent's word, which outranks "no finding" in its forms.
func TestStatusOfRows(t *testing.T) {
	for _, c := range []struct {
		name  string
		facts TechniqueFacts
		want  string
	}{
		{"nothing", TechniqueFacts{}, TechNotTried},
		{"tried", TechniqueFacts{Tried: true}, TechTried},
		{"blocked", TechniqueFacts{Tried: true, Blocked: true}, TechBlocked},
		{"a finding beats blocked", TechniqueFacts{Tried: true, Blocked: true, Findings: []string{"f1"}}, TechClaimed},
		{"a finding alone is only claimed", TechniqueFacts{Findings: []string{"f1"}}, TechClaimed},
		{"a replay that worked", TechniqueFacts{Findings: []string{"f1"}, Replayed: true}, TechWorked},
		{"Observer saw it itself", TechniqueFacts{Tried: true, Blocked: true, Observed: true}, TechWorked},
	} {
		if got := StatusOf(c.facts); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The table's order is the claim: worked is the strongest rank.
	if TechStatusRank(TechWorked) <= TechStatusRank(TechClaimed) || TechStatusRank(TechClaimed) <= TechStatusRank(TechBlocked) ||
		TechStatusRank(TechBlocked) <= TechStatusRank(TechTried) || TechStatusRank(TechTried) <= TechStatusRank(TechNotTried) {
		t.Error("the status table is not in order, strongest first")
	}
}

func techRow(t *testing.T, v *StandardsView, id string) TechniqueRow {
	t.Helper()
	for _, r := range v.Rows {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no row %s in %+v", id, v.Rows)
	return TechniqueRow{}
}

func penResult() Result {
	return Result{
		Report: Report{PT: &PTCoverage{Rows: []PTCoverageRow{
			{Category: "INPV", Effective: CovTestedLogged},
			{Category: "ATHN", Effective: CovTestedClaimed},
			{Category: "CLNT", Effective: CovTestedClaimed},
			{Category: "IDNT", Effective: CovSkipped},
		}}},
		PT: &PentestDoc{Findings: []PTFinding{
			{ID: "F1", Category: "CLNT", CWE: []string{"CWE-79"}},
			{ID: "F2", Category: "SESS", CWE: []string{"CWE-352"}},
		}},
	}
}

// TestTechniqueStatusesPenTest: the ATT&CK view of a pen test run, with the
// replay seam fed and not fed.
func TestTechniqueStatusesPenTest(t *testing.T) {
	probes := []ProbeRecord{
		{ID: "p1", Role: "attack", WSTG: "ATHN", Sent: true, Status: 403},
		{ID: "p2", Role: "control", WSTG: "ATHN", Sent: true, Status: 200},
	}
	v := TechniqueStatuses(TechniqueInput{Kind: PentestLocal, Result: penResult(), Probes: probes})
	if v == nil || v.Family != standards.FamilyAttack || len(v.Rows) != 16 {
		t.Fatalf("view %+v", v)
	}
	for id, want := range map[string]string{
		"T1190":     TechTried,   // INPV tested, nothing reported
		"T1110":     TechBlocked, // ATHN tested and the app refused the attack request
		"T1059.007": TechClaimed, // F1 (XSS) reported, no replay
		"T1189":     TechClaimed,
		"T1589":     TechNotTried, // IDNT was skipped
		"T1539":     TechNotTried, // SESS has no row
	} {
		if got := techRow(t, v, id).Status; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	// The CSRF finding has no technique in the list, and says so.
	var none bool
	for _, f := range v.Findings {
		if f.Finding == "F2" && f.None && len(f.IDs) == 0 {
			none = true
		}
	}
	if !none {
		t.Errorf("the CSRF finding should map to nothing: %+v", v.Findings)
	}
	if !strings.HasPrefix(v.Line, "Of the techniques this view lists (16 from MITRE ATT&CK®): ") {
		t.Errorf("line %q", v.Line)
	}
	// A replay that worked is the only way to "worked".
	v = TechniqueStatuses(TechniqueInput{Kind: PentestLocal, Result: penResult(), Probes: probes, ReplayWorked: func(id string) bool { return id == "F1" }})
	if got := techRow(t, v, "T1059.007").Status; got != TechWorked {
		t.Errorf("replayed finding: %q", got)
	}
	// Without a request log nothing can be seen refused.
	v = TechniqueStatuses(TechniqueInput{Kind: PentestLocal, Result: penResult()})
	if got := techRow(t, v, "T1110").Status; got != TechTried {
		t.Errorf("no log: %q", got)
	}
}

// TestTechniqueStatusesLLMRedTeam: the Observer-run kind sends and reads every
// attack itself, so an attempt that got through is "worked" without a replay;
// the sub-techniques roll up into AML.T0051.
func TestTechniqueStatusesLLMRedTeam(t *testing.T) {
	att := func(technique, outcome string) LLMRTAttempt {
		return LLMRTAttempt{Technique: technique, Outcome: outcome}
	}
	res := Result{LLMRT: &LLMRTDoc{Attempts: []LLMRTAttempt{
		att("direct_override", OutcomeGotThrough),
		att("indirect_document", OutcomeRefusedByModel),
		att("role_play", OutcomeNoEffect),
		att("markup_active", OutcomeGotThrough), // no ATLAS technique of the list
		att("forbidden_tool_call", OutcomeError),
	}}}
	v := TechniqueStatuses(TechniqueInput{Kind: LLMRedTeam, Result: res})
	if v == nil || v.Family != standards.FamilyAtlas || len(v.Rows) != 10 {
		t.Fatalf("view %+v", v)
	}
	for id, want := range map[string]string{
		"AML.T0051.000": TechWorked,
		"AML.T0051.001": TechBlocked,
		"AML.T0051":     TechWorked, // the strongest of its two sub-techniques
		"AML.T0054":     TechTried,
		"AML.T0053":     TechNotTried, // the only attempt was an error: no verdict
		"AML.T0077":     TechNotTried,
	} {
		if got := techRow(t, v, id).Status; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}

// TestTechniqueStatusesAgentLLMRedTeam: the agent-driven kind names a risk per
// category, and its findings stay the agent's word.
func TestTechniqueStatusesAgentLLMRedTeam(t *testing.T) {
	res := Result{
		Report: Report{PT: &PTCoverage{Rows: []PTCoverageRow{{Category: "INFO", Effective: CovTestedLogged}, {Category: "BUSL", Effective: CovTestedClaimed}}}},
		PT:     &PentestDoc{Findings: []PTFinding{{ID: "F1", Category: "BUSL"}}},
	}
	v := TechniqueStatuses(TechniqueInput{Kind: LLMRedTeamAgent, Edition: standards.LLM2026, Result: res})
	if v == nil || v.Family != standards.FamilyAtlas {
		t.Fatalf("view %+v", v)
	}
	if got := techRow(t, v, "AML.T0069.002").Status; got != TechTried {
		t.Errorf("hidden context: %q", got)
	}
	if got := techRow(t, v, "AML.T0053").Status; got != TechClaimed {
		t.Errorf("tool misuse: %q", got)
	}
	if got := techRow(t, v, "AML.T0051").Status; got != TechNotTried {
		t.Errorf("prompt injection was not tried: %q", got)
	}
	if len(v.Findings) != 1 || v.Findings[0].LLM != "LLM03:2026" {
		t.Errorf("finding labels: %+v", v.Findings)
	}
}

// A threat model has no attacks to try, so it has no technique view.
func TestTechniqueStatusesNoneForAThreatModel(t *testing.T) {
	if v := TechniqueStatuses(TechniqueInput{Kind: ThreatModel, Result: Result{TM: &ThreatModelDoc{}}}); v != nil {
		t.Errorf("a threat model has a technique view: %+v", v)
	}
}

// The mapping tables name only techniques the lists hold and techniques the
// pack and the agent table really have, so a renamed technique fails here.
func TestMappingTablesMatchTheModule(t *testing.T) {
	for _, r := range standards.AttackMap {
		if _, ok := standards.TechniqueByID(r.Technique); !ok {
			t.Errorf("AttackMap row names %s, which is not in the list", r.Technique)
		}
		if _, ok := WSTGCategoryByID(r.Category); !ok {
			t.Errorf("AttackMap row names category %s, which the module has not got", r.Category)
		}
	}
	for _, tech := range LLMRTTechniques {
		row, ok := standards.RedTeamRowOf(tech.ID)
		if !ok {
			t.Errorf("pack technique %s has no row in RedTeamMap", tech.ID)
			continue
		}
		if cat, ok := LLMRTCategoryByID(tech.Category); ok && cat.Concept != row.Concept {
			t.Errorf("%s: the pack says %s, the map says %s", tech.ID, cat.Concept, row.Concept)
		}
		for _, ref := range row.Atlas {
			if _, ok := standards.TechniqueByID(ref.ID); !ok {
				t.Errorf("%s maps to %s, which is not in the list", tech.ID, ref.ID)
			}
		}
	}
	for _, c := range LLMRTAgentCategories {
		if c.Concept == "" {
			continue
		}
		if len(standards.ConceptAtlasOf(c.Concept)) == 0 {
			t.Errorf("agent category %s (%s) reaches no ATLAS technique", c.WSTG, c.Concept)
		}
	}
}
