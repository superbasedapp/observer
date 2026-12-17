package secassess

import (
	"strings"
	"testing"
)

// The exports carry the edition and the technique view: an old run reads 2025,
// a new run 2026, every OWASP LLM id has its year, and MITRE's lines come with
// the technique table.
func TestExportsCarryTheEditionAndTheTechniqueView(t *testing.T) {
	res := Result{
		Report: Report{Contract: ContractPentest, PT: &PTCoverage{Rows: []PTCoverageRow{{Category: "INFO", Effective: CovTestedLogged}}}},
		PT:     &PentestDoc{Findings: []PTFinding{{ID: "F1", Category: "INPV", CWE: []string{"CWE-352"}}}},
	}
	for _, c := range []struct{ edition, want string }{{"", "2025"}, {"2026", "2026"}} {
		m := exMeta(RedTeamLocal)
		m.LLMEdition = c.edition
		m.Standards = TechniqueStatuses(TechniqueInput{Kind: RedTeamLocal, Result: res})
		b, err := RenderExportJSON(m, res)
		if err != nil {
			t.Fatal(err)
		}
		doc := exDecode(t, b)
		if doc.OWASPLLMEdition != c.want {
			t.Errorf("edition %q exported as %q, want %q", c.edition, doc.OWASPLLMEdition, c.want)
		}
		if doc.Standards == nil || doc.Standards.Family != "attack" || len(doc.StandardsNotices) != 1 || !strings.Contains(doc.StandardsNotices[0], "MITRE Corporation") {
			t.Errorf("the technique view or MITRE's line is missing: %+v %v", doc.Standards, doc.StandardsNotices)
		}
	}
	m := exMeta(RedTeamLocal)
	m.Standards = TechniqueStatuses(TechniqueInput{Kind: RedTeamLocal, Result: res})
	md := RenderMarkdown(m, res)
	exHas(t, md, "Techniques this run tried (MITRE ATT&CK®)", "Of the techniques this view lists (16 from MITRE ATT&CK®)",
		"T1594 ", "no ATT&CK technique in the list", "F1", "MITRE ATT&CK® Enterprise ATT&CK v")
	for _, banned := range []string{"verified", "confirmed", "covers ATT&CK", "ATT&CK coverage"} {
		if strings.Contains(strings.ToLower(md), strings.ToLower(banned)) {
			t.Errorf("the export says %q", banned)
		}
	}
}

// An AI threat shows OWASP's name under the run's edition, with the year.
func TestThreatModelExportNamesTheLLMEdition(t *testing.T) {
	res := exTM(t, func(m map[string]any) {})
	res.TM.Threats = append(res.TM.Threats, Threat{ID: "T99", Title: "agent power", Framework: FrameworkOWASPLLM, Category: "LLM03"})
	for _, c := range []struct{ edition, want string }{{"", "LLM03:2025 Supply Chain"}, {"2026", "LLM03:2026 Excessive Agency"}} {
		m := exMeta(ThreatModel)
		m.LLMEdition = c.edition
		if md := RenderMarkdown(m, res); !strings.Contains(md, c.want) {
			t.Errorf("edition %q: the export lacks %q", c.edition, c.want)
		}
	}
}
