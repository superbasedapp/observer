package secassess

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// The standards half of the exports (lane A4): the technique table of a run, the
// OWASP LLM edition its ids are numbered by, and the attribution and copyright
// lines the standards' ids and names carry. Both exports (Markdown and JSON)
// read the same view and the same notice builder, so they say the same thing.

// usesOWASPLLM reports whether the run's result names OWASP LLM Top 10 risks:
// an AI threat model, an LLM red team (either mode), or a view with LLM risks.
func usesOWASPLLM(res Result, v *StandardsView) bool {
	if res.LLMRT != nil {
		return true
	}
	if res.TM != nil {
		for _, t := range res.TM.Threats {
			if t.Framework == FrameworkOWASPLLM {
				return true
			}
		}
	}
	if v != nil {
		for _, f := range v.Findings {
			if f.LLM != "" {
				return true
			}
		}
		return v.Family == standards.FamilyAtlas && res.PT != nil
	}
	return false
}

// standardsNotices are the lines a file carries so a reader can tell where the
// ids and names come from: the OWASP attribution when the run names its risks,
// and the MITRE copyright and independence line of the family a technique view
// uses.
func standardsNotices(res Result, m ExportMeta) []string {
	var out []string
	if usesOWASPLLM(res, m.Standards) {
		out = append(out, "OWASP Top 10 for LLM Applications, "+standards.ResolveLLMEdition(m.LLMEdition)+" edition. "+standards.LLMAttribution)
	}
	if m.Standards != nil {
		out = append(out, m.Standards.Notice)
	}
	return out
}

// standardsLicence is the licence text MITRE publishes for the data of the
// technique list the run's view uses, on one line. MITRE's terms ask that a
// copy of the data carries the copyright line and the licence; a file Observer
// writes is such a copy of the ids. Reading it here is also what keeps the
// embedded licence files in the built program. "" when the run has no view.
func standardsLicence(m ExportMeta) string {
	if m.Standards == nil {
		return ""
	}
	return strings.Join(strings.Fields(standards.LicenceText(m.Standards.Family)), " ")
}

// mdStandards writes the technique table, the edition line and the notices.
// It writes nothing for a run that has none of them.
func mdStandards(w *mdWriter, m ExportMeta, res Result) {
	notices := standardsNotices(res, m)
	if m.Standards == nil && len(notices) == 0 {
		return
	}
	w.heading(2, "Standards")
	if usesOWASPLLM(res, m.Standards) {
		w.para("OWASP LLM ids in this report read under the " + standards.ResolveLLMEdition(m.LLMEdition) + " edition of the OWASP Top 10 for LLM Applications, and each is shown with its year (for example " + standards.LLMLabel(standards.ResolveLLMEdition(m.LLMEdition), "LLM01") + "). The numbering differs between editions, so an id without its year is ambiguous.")
	}
	if v := m.Standards; v != nil {
		mdTechniques(w, v)
	}
	for _, n := range notices {
		w.para(n)
	}
	if l := standardsLicence(m); l != "" {
		w.para("Licence of the " + m.Standards.FamilyName + " data: " + l)
	}
}

// mdTechniques writes one technique view as a table.
func mdTechniques(w *mdWriter, v *StandardsView) {
	w.heading(3, "Techniques this run tried ("+v.FamilyName+")")
	w.para(v.Line)
	words := map[string]string{}
	for _, s := range TechStatusTable {
		words[s.ID] = s.Words
	}
	rows := make([][]string, 0, len(v.Rows))
	for _, r := range v.Rows {
		fit := r.Strength
		if fit == "" {
			fit = "none"
		}
		found := make([]string, len(r.Findings))
		for i, f := range r.Findings {
			found[i] = mdText(f)
		}
		via := make([]string, len(r.Via))
		for i, x := range r.Via {
			via[i] = mdText(x)
		}
		rows = append(rows, []string{r.ID + " " + r.Name, words[r.Status], fit, strings.Join(found, ", "), strings.Join(via, ", ")})
	}
	w.table([]string{"Technique", "Status", "Fit", "Findings", "Reached through"}, rows)
	w.para("What the statuses mean:")
	for _, s := range TechStatusTable {
		w.bullet(0, s.Words+": "+s.Meaning)
	}
	w.blank()
	var none []string
	for _, f := range v.Findings {
		if f.None {
			none = append(none, mdText(f.Finding))
		}
	}
	if len(none) > 0 {
		w.para("Findings with " + standards.NoTechniqueWords + ": " + strings.Join(none, ", ") + ". That says something about the list, not about the run.")
	}
	for _, n := range v.Notes {
		w.para(n)
	}
}
