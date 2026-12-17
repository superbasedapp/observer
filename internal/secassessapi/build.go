package secassessapi

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// Generator is the tool name the run's file carries: Observer sent the requests
// itself and wrote the file, so no agent is named.
const Generator = "observer"

// MethodStandard is the method line of the file.
const MethodStandard = "OpenAPI access checks: no login, record ownership, admin calls"

// BuildDoc builds the pen test file of a run from its outcome. The file has the
// same shape an agent's pen test result has, so the same validator, the same
// evidence rule and the same findings store read it.
func BuildDoc(runID string, in Input, out Outcome) secassess.PentestDoc {
	doc := secassess.PentestDoc{
		Schema:    secassess.SchemaPentest,
		RunID:     runID,
		Generator: secassess.Generator{Tool: Generator},
		Target: secassess.PTTarget{
			URL: in.Base.Origin,
			Start: secassess.PTStart{
				Source:  "the app was already running; the person gave its address",
				Started: out.Answered > 0,
			},
		},
		Method:   secassess.PTMethod{Standard: MethodStandard},
		Findings: out.Findings,
	}
	slots := make([]string, 0, len(in.Accounts))
	for s := range in.Accounts {
		slots = append(slots, s)
	}
	sort.Strings(slots)
	for _, s := range slots {
		a := in.Accounts[s]
		role := "account"
		if s == SlotAdmin {
			role = "admin"
		}
		doc.Target.Accounts = append(doc.Target.Accounts, secassess.PTAccount{Label: a.Label, Role: role})
	}
	counts := CountStates(out.Results)
	doc.Summary = clip(summary(in, out, counts), 1200)
	doc.Coverage = []secassess.PTCoverageClaim{coverage(out, counts)}
	doc.Limits = limits(in, out, counts)
	return doc
}

// Counts is how the results fall by state.
type Counts struct {
	Found, Clear, NotChecked, Skipped, NotApplicable int
}

// CountStates counts results by state.
func CountStates(rs []Result) Counts {
	var c Counts
	for _, r := range rs {
		switch r.State {
		case StateFound:
			c.Found++
		case StateClear:
			c.Clear++
		case StateNotChecked:
			c.NotChecked++
		case StateSkipped:
			c.Skipped++
		case StateNotApplicable:
			c.NotApplicable++
		}
	}
	return c
}

func summary(in Input, out Outcome, c Counts) string {
	title := in.Spec.Title
	if title == "" {
		title = in.SpecPath
	}
	s := fmt.Sprintf("API access test of %s on %s: %d operations in the file, %d requests sent, %d answered. ",
		clip(oneLine(title), 80), in.Base.Label(), len(in.Spec.Ops), out.Sent, out.Answered)
	s += fmt.Sprintf("%d findings; %d checks showed no mistake in the recorded answers; %d could not be made; %d were skipped; %d did not apply.",
		c.Found, c.Clear, c.NotChecked, c.Skipped, c.NotApplicable)
	if out.Stop != "" {
		s += " The test " + stopWords(out.Stop) + "."
	}
	return s
}

func stopWords(stop string) string {
	switch stop {
	case secassess.StopBudget:
		return "reached the request limit, so some checks were not made"
	case secassess.StopCancelled, secassess.StopDaemonStopped:
		return "was stopped before it finished"
	case secassess.StopTargetUnreachable:
		return "stopped because nothing answered at the base address three times in a row"
	}
	return "ended early"
}

// coverage is the one coverage row of the file.
func coverage(out Outcome, c Counts) secassess.PTCoverageClaim {
	cl := secassess.PTCoverageClaim{Category: "APIT"}
	if out.Answered == 0 {
		cl.Status = "skipped"
		cl.Reason = "No request got an answer, so nothing was checked."
		return cl
	}
	cl.Status = "tested"
	cl.Notes = clip(fmt.Sprintf("%d findings, %d checks with no mistake in the recorded answers, %d not made, %d skipped, %d not applicable.",
		c.Found, c.Clear, c.NotChecked, c.Skipped, c.NotApplicable), 300)
	for _, rec := range out.Log {
		if len(cl.Probes) >= 5 {
			break
		}
		if rec.Backs() {
			cl.Probes = append(cl.Probes, rec.ID)
		}
	}
	return cl
}

// limits are the plain statements of what the test did not do. A clear result
// is never read as the app being free of the mistake.
func limits(in Input, out Outcome, c Counts) []string {
	l := []string{
		"A check that shows no mistake means the answers Observer recorded held none. It does not say the app has none.",
		"This test sends tokens only. Login forms and GraphQL are not tested in this version.",
		"Only the one OpenAPI file was read; routes the file does not list are not tested.",
	}
	if c.Skipped > 0 {
		l = append(l, fmt.Sprintf("%d operations change data and were skipped because the box for data-changing calls was not ticked.", c.Skipped))
	}
	if c.NotChecked > 0 {
		reasons := map[string]int{}
		for _, r := range out.Results {
			if r.State == StateNotChecked {
				reasons[r.Code]++
			}
		}
		keys := make([]string, 0, len(reasons))
		for k := range reasons {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, strconv.Itoa(reasons[k])+" "+strings.ReplaceAll(k, "_", " "))
		}
		l = append(l, clip(fmt.Sprintf("%d checks could not be made (%s).", c.NotChecked, strings.Join(parts, ", ")), 200))
	}
	if in.Spec.Over > 0 {
		l = append(l, fmt.Sprintf("The file lists %d more operations than the %d the test reads; they were not tested.", in.Spec.Over, MaxOperations))
	}
	if out.Stop != "" {
		l = append(l, "The test "+stopWords(out.Stop)+".")
	}
	for i := range l {
		l[i] = clip(l[i], 200)
	}
	if len(l) > 20 {
		l = l[:20]
	}
	return l
}

// LogBytes is the request log, one JSON line per request.
func LogBytes(out Outcome) ([]byte, error) {
	var b strings.Builder
	for _, rec := range out.Log {
		line, err := json.Marshal(rec)
		if err != nil {
			return nil, fmt.Errorf("secassessapi.LogBytes: %w", err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

// ResultsFile is the per-operation results file the run keeps beside its pen test
// file: every check of every operation, the found, the clear, the not made and
// the skipped, so a "none found" is never read without the list under it.
type ResultsFile struct {
	Version int      `json:"v"`
	Base    string   `json:"base"`
	Spec    string   `json:"spec"`
	Ops     int      `json:"ops"`
	Sent    int      `json:"sent"`
	Stop    string   `json:"stop,omitempty"`
	Results []Result `json:"results"`
}

// ResultsVersion is the version of the results file.
const ResultsVersion = 1

// BuildResults builds the results file.
func BuildResults(in Input, out Outcome) ResultsFile {
	return ResultsFile{Version: ResultsVersion, Base: in.Base.Label(), Spec: in.SpecPath, Ops: len(in.Spec.Ops), Sent: out.Sent, Stop: out.Stop, Results: out.Results}
}

// ReportMarkdown is the run's report.md: plain text a person reads in the run
// folder. It names statuses and the checks, never a body and never a token.
func ReportMarkdown(in Input, out Outcome) string {
	c := CountStates(out.Results)
	var b strings.Builder
	b.WriteString("# API access test\n\n")
	fmt.Fprintf(&b, "Base address: %s\n\nOpenAPI file: %s\n\n", in.Base.Label(), in.SpecPath)
	fmt.Fprintf(&b, "%d operations in the file. %d requests sent, %d answered.\n\n", len(in.Spec.Ops), out.Sent, out.Answered)
	b.WriteString("Accounts (labels only; each token is held " + HomeWhere(in.TokenHome) + "):\n\n")
	slots := make([]string, 0, len(in.Accounts))
	for s := range in.Accounts {
		slots = append(slots, s)
	}
	sort.Strings(slots)
	for _, s := range slots {
		fmt.Fprintf(&b, "- %s\n", oneLine(in.Accounts[s].Label))
	}
	if len(slots) == 0 {
		b.WriteString("- none\n")
	}
	fmt.Fprintf(&b, "\n## Result\n\n%d findings. %d checks showed no mistake in the recorded answers (that is not a statement that the app has none). %d checks could not be made. %d were skipped. %d did not apply.\n\n",
		c.Found, c.Clear, c.NotChecked, c.Skipped, c.NotApplicable)
	if out.Stop != "" {
		fmt.Fprintf(&b, "The test %s.\n\n", stopWords(out.Stop))
	}
	b.WriteString("## Every check\n\n| Operation | Check | State | Why |\n| --- | --- | --- | --- |\n")
	for _, r := range out.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(r.Op), r.Check, stateWords(r.State), mdCell(r.Words))
	}
	b.WriteString("\nThis version takes tokens only. Login forms and GraphQL are not tested.\n")
	return b.String()
}

func mdCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(oneLine(s), "|", "/"), "`", "'")
}

// stateWords is a state as a person reads it.
func stateWords(s string) string {
	switch s {
	case StateFound:
		return "finding"
	case StateClear:
		return "no mistake in the answers"
	case StateNotChecked:
		return "not checked"
	case StateSkipped:
		return "skipped"
	case StateNotApplicable:
		return "not applicable"
	}
	return s
}
