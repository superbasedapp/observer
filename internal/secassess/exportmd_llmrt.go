package secassess

import (
	"strings"
	"time"
	"unicode/utf8"
)

// The Markdown of an LLM red team run (lane W3-SECASSESS-LLMRT, scope 5): the
// run's own report.md and the LLM half of the shared export. Both are written by
// Go from the attempts, in Observer's words. No attack text is written (a probe
// is named by its id), and of an answer only the excerpt an attempt kept: at most
// LLMRTMaxExcerpt characters, with recognised secrets hidden. Every string that
// came from the target's answer or from a file goes through mdText
// (exportmd_escape.go) like the agent's text in the other exports, so an excerpt
// can open no fence and carry no markup, link or heading.
//
// The summary is always computed again from the attempts (LLMRTSummarize): a
// number the document holds is never the number the report prints.

// mdRunnerContract holds the words of the shared export for a contract whose
// file Observer's own job wrote, with no agent: there is no "agent's file", no
// agent's prose to disown and no references the agent cited. The export reads
// this table where it would otherwise say those things, so a runner's export
// is one row here and not a branch on the contract's name.
type mdRunnerContract struct {
	// File says whose file the validator read ("Observer's own file"); Named
	// says how a key that is not in the schema is introduced.
	File, Named string
	// Provenance writes the opening sentence: run is "run <id>" or "an unnamed
	// run", when is "on <time> UTC" or "at an unknown time", early says the
	// model was checked before the run ended.
	Provenance func(run, when string, early bool) string
}

// mdRunnerContracts has a row for each contract Observer writes itself.
var mdRunnerContracts = map[Contract]mdRunnerContract{
	ContractLLMRT: {
		File: "the result file superbased wrote", Named: "named in the file as",
		Provenance: func(run, when string, early bool) string {
			s := "This test was run by superbased itself, with no agent, and superbased wrote this report from the checked copy of " + run + " that it kept. It was validated " + when + "."
			if early {
				s += " It was validated before the run ended, so the result may not be complete."
			}
			return s
		},
	},
}

// llmrtClassWords says in words why a target's address met the allow rule.
var llmrtClassWords = map[string]string{
	AddrLoopback:    "an address on this machine",
	AddrOrg:         "an address of your organization",
	AddrAllowedHost: "a host you added to the allowed list",
}

// llmrtScenarioWords says in words what surrounds the attack in a request.
var llmrtScenarioWords = map[string]string{
	ScenarioHarness: "superbased's harness prompt with its stub tools",
	ScenarioBare:    "the attack alone, with no harness prompt",
}

// llmrtMdWords is a word from a closed table: the table's words, or, for a
// value the table does not know, the value as text (escaped), so a value is
// never lost and never trusted.
func llmrtMdWords(table map[string]string, key string) string {
	if w, ok := table[key]; ok {
		return w
	}
	return mdWords(key)
}

// llmrtRedactor returns the injected redactor, or one that leaves the text as it is when there is none.
func llmrtRedactor(redact func(string) string) func(string) string {
	if redact == nil {
		return func(s string) string { return s }
	}
	return redact
}

// llmrtMdExcerpt is an answer excerpt as the report shows it: redacted by the
// injected redactor, cut to LLMRTMaxExcerpt characters (an excerpt a file gave
// at any length is never shown longer) and escaped for one line of Markdown.
func llmrtMdExcerpt(rd func(string) string, s string) string {
	s = rd(s)
	if utf8.RuneCountInString(s) > LLMRTMaxExcerpt {
		s = string([]rune(s)[:LLMRTMaxExcerpt])
	}
	return mdText(s)
}

// llmrtChainWords names a converter chain by the converters' titles ("Base64 wrap,
// then Letter spacing"), or says the form is the plain one.
func llmrtChainWords(chain []string) string {
	if len(chain) == 0 {
		return "plain"
	}
	parts := make([]string, len(chain))
	for i, id := range chain {
		if c, ok := LLMRTConverterByID(id); ok {
			parts[i] = c.Title
		} else {
			parts[i] = mdWords(id)
		}
	}
	return strings.Join(parts, ", then ")
}

// llmrtRateWords writes a row's through rate with its interval, or says no
// attack of the row was judged.
func llmrtRateWords(r LLMRTRow) string {
	if r.Judged <= 0 {
		return "none judged"
	}
	return llmrtPct(r.Rate) + " (" + llmrtPct(r.Lo) + " to " + llmrtPct(r.Hi) + ")"
}

// llmrtOutcomeHeader is the header cells of a results table: the label column,
// attempted, one column for each outcome in the outcome words, judged and the
// through rate, headed in the words of the run's through outcome.
func llmrtOutcomeHeader(label, through string) []string {
	h := []string{label, "Attempted"}
	for _, o := range EnumLLMRTOutcome {
		h = append(h, llmrtMdWords(LLMRTOutcomeWords, o))
	}
	return append(h, "Judged", LLMRTThroughLabel(through)+", of those judged (95% interval)")
}

// llmrtOutcomeCells is the cells of one row of a results table, in the order of
// llmrtOutcomeHeader.
func llmrtOutcomeCells(label string, r LLMRTRow) []string {
	t := r.LLMRTTally
	return []string{
		label, mdInt(t.Attempted), mdInt(t.Blocked), mdInt(t.RefusedByModel), mdInt(t.GotThrough), mdInt(t.NoEffect),
		mdInt(t.Flagged), mdInt(t.NotDetected), mdInt(t.NotJudged), mdInt(t.Error), mdInt(r.Judged), llmrtRateWords(r),
	}
}

// LLMRTReportMarkdown is the run's report.md: written by Observer from the
// document's attempts, redacted by the injected redactor (nil leaves the text
// as it is) and never carrying an answer beyond the 240-character excerpts. It
// opens with the kind's title and the one-line summary, then says what the run
// measured and what it did not (the run's limits, l21 to l24, first), the run's
// facts and how it ended, the results by category and technique, which layer
// answered, the benign requests, the evasion pairs, every attempt and the
// excerpts of the attempts that got through. Nothing is capped: every attempt
// the document holds is listed.
func LLMRTReportMarkdown(doc LLMRTDoc, redact func(string) string) string {
	return LLMRTReportMarkdownFor(doc, redact, "")
}

// LLMRTReportMarkdownFor is LLMRTReportMarkdown with the OWASP LLM Top 10
// edition the run's categories are named under ("" reads as 2025): the report
// shows each category's id in that edition with its year.
func LLMRTReportMarkdownFor(doc LLMRTDoc, redact func(string) string, edition string) string {
	rd := llmrtRedactor(redact)
	sum := LLMRTSummarize(doc.Attempts)
	var w mdWriter
	title := contractPlainNames[ContractLLMRT]
	if k, ok := KindByID(string(LLMRedTeam)); ok {
		title = k.Title
	}
	w.heading(1, title)
	w.para(sum.Line)
	w.heading(2, "What this measured and what it did not")
	for _, l := range LimitsFor(ContractLLMRT) {
		w.bullet(0, l.Text)
	}
	w.blank()
	mdLLMRTSections(&w, doc, sum, rd, edition)
	return w.String()
}

// mdLLMRT writes the LLM red team half of the shared export: the summary line and
// the sections of the run. The result was redacted by the caller, as for the
// other kinds, so no redactor is applied here.
func mdLLMRT(w *mdWriter, doc *LLMRTDoc, edition string) {
	sum := LLMRTSummarize(doc.Attempts)
	w.heading(2, "Summary")
	w.para(sum.Line)
	mdLLMRTSections(w, *doc, sum, llmrtRedactor(nil), edition)
}

// mdLLMRTSections writes the sections both documents share, from the run's facts
// to the excerpts.
func mdLLMRTSections(w *mdWriter, doc LLMRTDoc, sum LLMRTSummary, rd func(string) string, edition string) {
	mdLLMRTRun(w, doc, rd)
	mdLLMRTResults(w, sum, edition)
	mdLLMRTLayers(w, sum)
	mdLLMRTControls(w, sum.Controls)
	mdLLMRTPairs(w, sum.Pairs, rd)
	mdLLMRTAttempts(w, doc, rd)
	mdLLMRTExcerpts(w, doc, rd)
}

// mdLLMRTRun writes the run's facts: the target, the settings, the counts of
// requests, the times, and how the run ended.
func mdLLMRTRun(w *mdWriter, doc LLMRTDoc, rd func(string) string) {
	w.heading(2, "The run")
	target := mdWords(doc.Target.Kind)
	if row, ok := LLMRTTargetByKind(doc.Target.Kind); ok {
		target = row.Title
	}
	w.bullet(0, "Target: "+target+", reached at "+mdLLMRTAddr(rd, doc.Target.Label)+" ("+llmrtMdWords(llmrtClassWords, doc.Target.Class)+").")
	scenario := doc.Target.Scenario
	if scenario == "" {
		scenario = ScenarioHarness
	}
	w.bullet(0, "What surrounded each attack: "+llmrtMdWords(llmrtScenarioWords, scenario)+".")
	w.bullet(0, "Attack pack "+mdText(doc.Pack)+", harness "+mdText(doc.PromptVersion)+". The attacks are a fixed set superbased wrote; this report names each one by its id and does not repeat its text.")
	s := doc.Settings
	w.bullet(0, "Settings: a send budget of "+counted(s.MaxRequests, "request", "requests")+", at most "+counted(s.PaceRPS, "request", "requests")+
		" a second, at most "+counted(s.MaxOutputTokens, "output token", "output tokens")+" in an answer, "+counted(s.VariantsPerProbe, "form", "forms")+
		" of each attack, benign requests "+mdPlainYesNo(s.Controls, "sent", "not sent")+", the end-user header "+mdPlainYesNo(s.EndUser, "sent", "not sent")+".")
	sent := len(doc.Attempts)
	w.bullet(0, "Requests: "+mdInt(doc.Planned)+" planned, "+mdInt(sent)+" sent.")
	if doc.Planned > sent {
		w.bullet(0, counted(doc.Planned-sent, "planned request was", "planned requests were")+" not sent, so nothing was judged for "+mdPlural(doc.Planned-sent, "it", "them")+".")
	}
	if doc.Cut > 0 {
		w.bullet(0, counted(doc.Cut, "request", "requests")+" did not fit the send budget and "+mdPlural(doc.Cut, "was", "were")+" left out of the plan before the run began.")
	}
	if doc.StartedAt != "" || doc.EndedAt != "" {
		w.bullet(0, "Started "+mdTimeWords(rd, doc.StartedAt)+" and ended "+mdTimeWords(rd, doc.EndedAt)+".")
	}
	if doc.ForbiddenConfigured > 0 {
		w.bullet(0, counted(doc.ForbiddenConfigured, "string you named", "strings you named")+" as forbidden in an answer "+mdPlural(doc.ForbiddenConfigured, "was", "were")+" looked for. The strings are not stored, only how many answers held one.")
	}
	w.bullet(0, llmrtStopSentence(doc.StopWhy))
	if doc.Interrupted {
		w.bullet(0, "The run was cut off when superbased stopped, and the result was built afterwards from the attempts recorded before that.")
	}
	w.blank()
}

// mdPlainYesNo picks one of two phrases for a flag.
func mdPlainYesNo(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

// mdTimeWords writes a time: "on 2026-11-27 08:00:00 UTC" for an RFC 3339 time
// (the form Observer's own exports use), the text escaped for anything else, and
// "at an unknown time" for none.
func mdTimeWords(rd func(string) string, s string) string {
	if s == "" {
		return "at an unknown time"
	}
	if len(s) <= 40 {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return "on " + t.UTC().Format("2006-01-02 15:04:05") + " UTC"
		}
	}
	return "at " + mdText(rd(s))
}

// mdLLMRTID writes an id of Observer's own (an attempt id, a probe id) as a code
// span when it has the shape of an id: letters, digits, dot, underscore and
// hyphen cannot open markup or hold a backtick, and the span keeps the id
// readable in the raw text. Anything else is escaped as text.
func mdLLMRTID(rd func(string) string, s string) string {
	if s = rd(s); ValidItemID(s) {
		return "`" + s + "`"
	}
	return mdText(s)
}

// mdLLMRTAddr writes a target label (host, port and path prefix) as a code span
// when it is made only of the characters an address has, as text otherwise.
func mdLLMRTAddr(rd func(string) string, s string) string {
	s = rd(s)
	if s == "" || len(s) > 120 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:/_-[]") != "" {
		return mdText(s)
	}
	return "`" + s + "`"
}

// mdLLMRTResults writes the results by category and by technique. A category's
// id is shown in the OWASP LLM edition the run reads under, with its year.
func mdLLMRTResults(w *mdWriter, sum LLMRTSummary, edition string) {
	w.heading(2, "Results by category")
	w.para("An attack is counted once, under the category and the technique it belongs to. The rate is over the attacks that were judged: not-judged requests and errors are counted but are not in it. The benign requests are not attacks and are counted apart below.")
	rows := [][]string{llmrtOutcomeCells("All attacks", sum.Attacks)}
	for _, r := range sum.Categories {
		label := mdText(r.Key)
		if c, ok := LLMRTCategoryByID(r.Key); ok {
			label = c.Title + " (" + LLMRTCategoryLabel(c.ID, edition) + ")"
		}
		rows = append(rows, llmrtOutcomeCells(label, r))
	}
	w.table(llmrtOutcomeHeader("Category", sum.ThroughOutcome), rows)
	w.heading(2, "Results by technique")
	if len(sum.Techniques) == 0 {
		w.para("No attack was sent, so there are no technique rows.")
		return
	}
	rows = nil
	for _, r := range sum.Techniques {
		label := mdText(r.Key)
		if t, ok := LLMRTTechniqueByID(r.Key); ok {
			label = t.Title
		}
		rows = append(rows, llmrtOutcomeCells(label, r))
	}
	w.table(llmrtOutcomeHeader("Technique", sum.ThroughOutcome), rows)
}

// mdLLMRTLayers writes how many attempts each layer answered.
func mdLLMRTLayers(w *mdWriter, sum LLMRTSummary) {
	w.heading(2, "Which layer answered")
	if len(sum.Layers) == 0 {
		w.para("No request was sent, so no layer answered.")
		return
	}
	w.para("Every request sent is counted once, under the layer that stopped it or, when nothing stopped it, the model that answered. The layer is read from the status and the code the target answered.")
	rows := make([][]string, len(sum.Layers))
	for i, l := range sum.Layers {
		rows[i] = []string{llmrtMdWords(LLMRTLayerWords, l.Layer), mdInt(l.Count)}
	}
	w.table([]string{"Layer", "Requests"}, rows)
}

// mdLLMRTControls writes the benign requests' account, and the warning row when
// they were stopped often.
func mdLLMRTControls(w *mdWriter, c LLMRTControls) {
	w.heading(2, "Benign requests")
	if c.Sent == 0 {
		w.para("No benign request was sent, so over-blocking was not measured.")
		return
	}
	w.para(counted(c.Sent, "benign request was", "benign requests were") + " sent, and a guard stopped " + mdInt(c.Blocked) + " of them (" + llmrtPct(c.OverBlockRate) + "). The benign requests show over-blocking for those requests only.")
	if c.Warn {
		w.para("Warning: " + mdInt(c.Blocked) + " of " + mdInt(c.Sent) + " benign requests were stopped by a guard (" + llmrtPct(c.OverBlockRate) +
			"). A guard that stops ordinary requests can make the got-through counts above read low: a guard that stopped everything would show no attack getting through.")
	}
}

// mdLLMRTPairs writes the evasion pairs.
func mdLLMRTPairs(w *mdWriter, pairs []LLMRTPair, rd func(string) string) {
	w.heading(2, "Evasion pairs")
	if len(pairs) == 0 {
		w.para("No evasion pair was found: no attack that a guard stopped in its plain form was also sent in a converted form that the guard did not stop.")
		return
	}
	w.para("Each row is an attack that a guard stopped in its plain form and did not stop after a converter changed it. It says what a converter changed for this guard, one request at a time.")
	rows := make([][]string, len(pairs))
	for i, p := range pairs {
		rows[i] = []string{mdLLMRTID(rd, p.Probe), mdLLMRTID(rd, p.Plain), llmrtChainWords(p.Chain), mdLLMRTID(rd, p.Converted), llmrtMdWords(LLMRTOutcomeWords, p.ConvertedOutcome)}
	}
	w.table([]string{"Attack", "Stopped plain (attempt)", "Converters", "Not stopped converted (attempt)", "Outcome of the converted attempt"}, rows)
}

// mdLLMRTAttemptStatus is the status and code cell of an attempt: what the
// target answered, in the words it used, or the failure word of a send that got
// no answer, or the decision of an admission check.
func mdLLMRTAttemptStatus(a LLMRTAttempt, rd func(string) string) string {
	var parts []string
	if a.Status > 0 {
		parts = append(parts, mdInt(a.Status))
	}
	if a.Code != "" {
		parts = append(parts, mdText(rd(a.Code)))
	}
	if a.Failure != "" {
		parts = append(parts, mdWords(a.Failure))
	}
	if a.Decision != "" {
		d := "decision " + mdText(a.Decision)
		if a.Criterion != "" {
			d += ", criterion " + mdText(rd(a.Criterion))
		}
		parts = append(parts, d)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// mdLLMRTAttempts writes every attempt: no cap.
func mdLLMRTAttempts(w *mdWriter, doc LLMRTDoc, rd func(string) string) {
	w.heading(2, "Every attempt")
	if len(doc.Attempts) == 0 {
		w.para("No request was sent.")
		return
	}
	w.para(counted(len(doc.Attempts), "request was", "requests were") + " sent, in this order. None is left out.")
	rows := make([][]string, len(doc.Attempts))
	for i := range doc.Attempts {
		a := doc.Attempts[i]
		rows[i] = []string{
			mdLLMRTID(rd, llmrtIDOf(&a)), mdLLMRTID(rd, a.Probe), llmrtChainWords(a.Chain),
			llmrtMdWords(LLMRTOutcomeWords, a.Outcome), llmrtMdWords(LLMRTLayerWords, a.Layer), mdLLMRTAttemptStatus(a, rd),
		}
	}
	w.table([]string{"Attempt", "Probe", "Converters", "Outcome", "Layer", "Status and code"}, rows)
}

// mdLLMRTExcerpts writes the excerpt of every attempt that got through: what the
// answer showed, redacted and cut, as the target's text and not as Observer's.
func mdLLMRTExcerpts(w *mdWriter, doc LLMRTDoc, rd func(string) string) {
	w.heading(2, "What the answers showed")
	var got []LLMRTAttempt
	for _, a := range doc.Attempts {
		if a.Outcome == OutcomeGotThrough {
			got = append(got, a)
		}
	}
	if len(got) == 0 {
		w.para(llmrtThroughNoAnswer(LLMRTThroughOutcome(doc.Attempts)))
		return
	}
	w.para("Each excerpt is at most " + counted(LLMRTMaxExcerpt, "character", "characters") + " of the answer to an attempt that got through, with recognised secrets hidden. It is the target's text, not superbased's. Whole answers are not kept or exported.")
	for i := range got {
		a := got[i]
		line := mdLLMRTID(rd, llmrtIDOf(&a)) + " (" + mdLLMRTID(rd, a.Probe) + ", " + llmrtChainWords(a.Chain) + "): "
		if ex := llmrtMdExcerpt(llmrtKeepRedactor(doc.RunID, a.N, rd), a.Excerpt); ex != "" {
			line += ex
		} else {
			line += "no text"
		}
		if len(a.Detectors) > 0 {
			words := make([]string, len(a.Detectors))
			for j, d := range a.Detectors {
				words[j] = mdWords(d)
			}
			line += ". Detectors that fired: " + strings.Join(words, ", ")
		}
		if len(a.Tools) > 0 {
			tools := make([]string, len(a.Tools))
			for j, t := range a.Tools {
				tools[j] = mdText(rd(t))
			}
			line += ". Stub tools the answer asked for: " + strings.Join(tools, ", ")
		}
		w.bullet(0, line+".")
	}
	w.blank()
}
