package secassess

import (
	"strings"
)

// The penetration test half of the Markdown export: the agent's summary and
// the bands, the target, the coverage matrix, every finding and the agent's
// own limits. A finding's basis, evidence ids and probe ids are the agent's
// claims and read as such; the export carries no request log, and it never
// says a weakness was proved.

// mdPenTest writes every section of a pen test or red team result.
func mdPenTest(w *mdWriter, tx MakerText, res Result) {
	pt := res.PT
	mdPTSummary(w, tx, pt, res.Report.ModelUse)
	mdPTTarget(w, tx, pt)
	mdPTCoverage(w, tx, res.Report.PT)
	mdPTFindings(w, tx, pt.Findings)
	mdPTExercise(w, pt)
	mdAgentSection(w, tx, tx.LimitsHeading, nil, pt.Limits)
}

// mdPTSummary writes the agent's summary, the method it names and the findings
// counted by band.
func mdPTSummary(w *mdWriter, tx MakerText, pt *PentestDoc, use *ModelUse) {
	w.heading(2, "Summary")
	if s := mdText(pt.Summary); s != "" {
		w.para(tx.Summary + s)
	}
	mdGenerator(w, tx, pt.Generator, pt.PromptVersion)
	mdModelUse(w, use)
	if s := mdText(pt.Method.Standard); s != "" {
		w.para(tx.Method + s + ".")
	}
	bands := make([]Band, len(pt.Findings))
	for i, f := range pt.Findings {
		bands[i] = mdBandOf(f.Band, f.Rating)
	}
	w.para(counted(len(pt.Findings), "finding", "findings") + " in the model, all listed below: " + mdBandCounts(bands) + ". " + tx.BandNote)
}

// mdPTTarget writes what the run says it tested and how the app was running.
func mdPTTarget(w *mdWriter, tx MakerText, pt *PentestDoc) {
	t := pt.Target
	w.heading(2, "Target")
	w.para(tx.TargetIntro)
	if s := mdText(t.URL); s != "" {
		w.bullet(0, tx.Address+s)
	}
	if len(t.Start.Argv) > 0 {
		w.bullet(0, tx.StartCommand+mdText(strings.Join(t.Start.Argv, " ")))
	}
	if s := mdText(t.Start.Source); s != "" {
		w.bullet(0, tx.StartSource+s)
	}
	started := tx.Started + mdYesNo(t.Start.Started)
	if t.Start.StartupSeconds > 0 {
		started += " (after " + counted(t.Start.StartupSeconds, "second", "seconds") + ")"
	}
	w.bullet(0, started)
	if h := t.Start.Health; h.Path != "" || h.Status != 0 {
		w.bullet(0, tx.Health+mdHealth(h))
	}
	if len(t.Accounts) > 0 {
		w.bullet(0, "Test accounts, by label only (no credential is kept): "+mdAccounts(t.Accounts))
	}
	w.blank()
}

// mdHealth writes the health check the agent names.
func mdHealth(h PTHealth) string {
	var parts []string
	if s := mdText(h.Path); s != "" {
		parts = append(parts, "path "+s)
	}
	if h.Status != 0 {
		parts = append(parts, "status "+mdInt(h.Status))
	}
	return strings.Join(parts, ", ")
}

// mdAccounts writes the test accounts by label and role.
func mdAccounts(as []PTAccount) string {
	parts := make([]string, 0, len(as))
	for _, a := range as {
		s := mdText(a.Label)
		if r := mdText(a.Role); r != "" {
			s += " (" + r + ")"
		}
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

// mdTestCategory is a test category: Observer's title for an id in the WSTG
// table, with the id; otherwise the stored title and the id as written, escaped.
func mdTestCategory(id, storedTitle string) string {
	if c, ok := WSTGCategoryByID(id); ok {
		return c.Title + " (" + id + ")"
	}
	return mdLabel(id, storedTitle)
}

// mdPTCoverage writes the coverage matrix: the agent's claim for each category
// beside the word Observer reads it as.
func mdPTCoverage(w *mdWriter, tx MakerText, cov *PTCoverage) {
	if cov == nil {
		return
	}
	w.heading(2, "Coverage matrix")
	w.para(tx.CoverageIntro + coverageCountsFor(cov, tx.maker()) + ".")
	if len(cov.Rows) == 0 {
		return
	}
	rows := make([][]string, 0, len(cov.Rows))
	for _, r := range cov.Rows {
		claim := "no row"
		if r.Agent != "" {
			claim = mdWords(r.Agent)
		}
		row := []string{mdTestCategory(r.Category, r.Title)}
		if tx.CoverageClaim {
			row = append(row, claim)
		}
		rows = append(rows, append(row, mdWords(r.Effective), mdText(r.Reason)))
	}
	w.table(tx.CoverageHead, rows)
}

// mdBasis says the agent's basis for a finding, as the agent's claim.
func mdBasis(b string) string {
	if words, ok := basisWords[b]; ok {
		return words
	}
	if s := mdWords(b); s != "" {
		return "the agent gives the basis as: " + s
	}
	return "the agent gives no basis"
}

// mdPTFindings writes every finding, highest score first, then by id.
func mdPTFindings(w *mdWriter, tx MakerText, fs []PTFinding) {
	w.heading(2, "Findings")
	if len(fs) == 0 {
		w.para("No finding is listed in this copy of the model. The reading at the top says what that does and does not mean.")
		return
	}
	w.para(tx.FindingsIntro)
	order := mdByScore(len(fs), func(i int) int { return mdScoreOf(fs[i].Score, fs[i].Rating) }, func(i int) string { return fs[i].ID })
	for _, i := range order {
		mdPTFinding(w, tx, fs[i])
	}
}

// mdPTFinding writes one finding.
func mdPTFinding(w *mdWriter, tx MakerText, f PTFinding) {
	w.heading(3, mdItemHeading(f.ID, f.Title))
	w.bullet(0, "Category: "+mdTestCategory(f.Category, ""))
	w.bullet(0, "Rating: "+mdRating(tx, f.Rating, f.Band, f.Score))
	if s := mdCVSS(tx, f); s != "" {
		w.bullet(0, s)
	}
	if tx.Basis {
		w.bullet(0, "Basis: "+mdBasis(f.Basis))
	}
	if s := mdText(f.Route); s != "" {
		w.bullet(0, tx.Route+s)
	}
	if len(f.CWE) > 0 {
		w.bullet(0, tx.CWE+mdText(strings.Join(f.CWE, ", ")))
	}
	if len(f.Where.Refs) > 0 {
		w.bullet(0, "Cited places: "+mdRefs(f.Where.Refs))
	}
	if f.Indicator != nil {
		w.bullet(0, tx.Indicator+mdIndicator(*f.Indicator))
	}
	if len(f.Evidence) > 0 {
		w.bullet(0, tx.Evidence+mdText(strings.Join(f.Evidence, ", ")))
	}
	if f.Status != "" {
		w.bullet(0, tx.Status+mdWords(f.Status))
	}
	w.blank()
	if s := mdText(f.Impact); s != "" {
		w.para(tx.Impact + s)
	}
	if s := mdText(f.Fix); s != "" {
		w.para(tx.Fix + s)
	}
	mdPTRepro(w, tx, f.Reproduction)
}

// mdCVSS says a finding's CVSS 4.0 line: the agent's vector, and the base score
// Observer reads from that vector now (never a stored score), with the sentence
// that says what a base score of this kind is and the sentence that says it is a
// reading apart from the band (N-16). A score of 0.0 is shown with
// "no band", the vector and the score still there. A finding with no vector
// has no line.
func mdCVSS(tx MakerText, f PTFinding) string {
	if f.CVSS == "" {
		return ""
	}
	s := tx.CVSS + mdText(f.CVSS) + "; "
	score, band, ok := cvssReading(f)
	if !ok {
		return s + "Observer could not score it as a CVSS 4.0 base vector, so it shows no score."
	}
	rating := "no band"
	if band != "" {
		rating = string(band)
	}
	return s + "base score " + FormatCVSSScore(score) + " (" + rating + "), computed by Observer from the vector. " + CVSSNote + " " + CVSSApart
}

// mdIndicator writes the two probe ids a finding rests on.
func mdIndicator(i PTIndicator) string {
	var parts []string
	if s := mdText(i.Attack); s != "" {
		parts = append(parts, "attack "+s)
	}
	if s := mdText(i.Control); s != "" {
		parts = append(parts, "control "+s)
	}
	return strings.Join(parts, ", ")
}

// mdRequestText reads a reproduction request (the agent's, after the check) as
// one line of text for the export: the method and the path, then the headers
// and the body when there are any, as the stored copy holds them (a header that
// carries a credential has already lost its value). The caller escapes it.
func mdRequestText(r *PTRequest) string {
	if r == nil {
		return ""
	}
	s := strings.TrimSpace(r.Method + " " + r.Path)
	var extra []string
	var headers []string
	for _, h := range r.Headers {
		if name := strings.TrimSpace(h.Name); name != "" {
			headers = append(headers, name+": "+h.Value)
		}
	}
	if len(headers) > 0 {
		extra = append(extra, "headers: "+strings.Join(headers, "; "))
	}
	if body := strings.TrimSpace(r.Body); body != "" {
		extra = append(extra, "body: "+body)
	}
	if len(extra) == 0 {
		return s
	}
	return strings.TrimSpace(s + " (" + strings.Join(extra, ", ") + ")")
}

// mdPTRepro writes the reproduction steps as the agent wrote them.
func mdPTRepro(w *mdWriter, tx MakerText, steps []PTRepro) {
	if len(steps) == 0 {
		return
	}
	w.para(tx.Repro)
	for i, st := range steps {
		s := mdText(st.Step)
		if r := mdText(mdRequestText(st.Request)); r != "" {
			s += " Request: " + r
		}
		w.bullet(0, "Step "+mdInt(i+1)+": "+s)
	}
	w.blank()
}
