package secassess

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// rdCounts builds a pen test coverage report whose rows are given by the
// effective-word counts; the rows are the sum of the counts.
func rdCounts(started bool, counts map[string]int) *PTCoverage {
	pt := &PTCoverage{Started: started, Counts: counts}
	for word, n := range counts {
		for i := 0; i < n; i++ {
			pt.Rows = append(pt.Rows, PTCoverageRow{Effective: word})
		}
	}
	return pt
}

// rdPTResult is a pen test result holding the checked model.
func rdPTResult(pt *PTCoverage, findings int) Result {
	doc := &PentestDoc{Findings: make([]PTFinding, findings)}
	return Result{Report: Report{State: ValidationValid, Contract: ContractPentest, PT: pt}, PT: doc}
}

// rdLLMRTResult is an LLM red team result holding the checked document.
func rdLLMRTResult(doc LLMRTDoc) Result {
	return Result{Report: Report{State: ValidationValid, Contract: ContractLLMRT}, LLMRT: &doc}
}

// rdTMResult is a threat model result holding the checked model.
func rdTMResult(tm *TMCoverage, threats int) Result {
	doc := &ThreatModelDoc{Threats: make([]Threat, threats)}
	return Result{Report: Report{State: ValidationValid, Contract: ContractThreatModel, TM: tm}, TM: doc}
}

// rdStoredPT is a stored copy that did not fit: the report is kept, the model
// is nil, and the counts say how many findings the validation kept.
func rdStoredPT(pt *PTCoverage, counts map[string]Count) Result {
	return Result{Report: Report{State: ValidationPartial, Contract: ContractPentest, PT: pt, Counts: counts}}
}

// rdStoredTM is the threat model counterpart of rdStoredPT.
func rdStoredTM(tm *TMCoverage, counts map[string]Count) Result {
	return Result{Report: Report{State: ValidationPartial, Contract: ContractThreatModel, TM: tm, Counts: counts}}
}

// rdValidated validates a baseline document after an edit, with the test
// project behind the references.
func rdValidated(t *testing.T, c Contract, doc string, fn func(m map[string]any)) Result {
	t.Helper()
	return Validate(edit(t, doc, fn), optsFor(c))
}

const (
	rdExampleCounts = "5 of 8 categories claimed, 0 with a logged request, 1 skipped, 1 not applicable, 1 with a tool unavailable"
	rdTailPT        = "; this is not proof that none exists."
)

// rdCase is one row of the reading tables: a result and the two strings the
// functions return for it.
type rdCase struct {
	name     string
	res      Result
	reading  string
	coverage string
}

// rdCases is the one table every reading test walks, so the wording pin covers
// every case the functions tell apart.
func rdCases(t *testing.T) []rdCase {
	t.Helper()
	example := map[string]int{CovTestedClaimed: 5, CovSkipped: 1, CovNotApplicable: 1, CovToolUnavailable: 1}
	logged := map[string]int{CovTestedClaimed: 5, CovTestedLogged: 4, CovSkipped: 2, CovNotApplicable: 1}
	everyPart := map[string]int{CovTestedClaimed: 1, CovTestedLogged: 1, CovSkipped: 1, CovNotStarted: 1, CovNotApplicable: 1, CovToolUnavailable: 1, CovMissing: 1}
	notStarted12 := map[string]int{CovNotStarted: 12}
	return []rdCase{
		{
			name:     "pen test, target not started, 12 categories, no findings",
			res:      rdPTResult(rdCounts(false, notStarted12), 0),
			reading:  "The target was not started, so nothing was tested in a running application: all 12 categories read as skipped. No weakness was reported; this is not proof that none exists.",
			coverage: "Covered by the agent: 0 of 12 categories claimed, 0 with a logged request, 12 skipped (target not started).",
		},
		{
			name:     "pen test, target not started, one category",
			res:      rdPTResult(rdCounts(false, map[string]int{CovNotStarted: 1}), 0),
			reading:  "The target was not started, so nothing was tested in a running application: the 1 category reads as skipped. No weakness was reported; this is not proof that none exists.",
			coverage: "Covered by the agent: 0 of 1 categories claimed, 0 with a logged request, 1 skipped (target not started).",
		},
		{
			name:     "pen test, target not started, no coverage rows",
			res:      rdPTResult(rdCounts(false, map[string]int{}), 0),
			reading:  "The target was not started, so nothing was tested in a running application. No weakness was reported; this is not proof that none exists.",
			coverage: "Covered by the agent: 0 of 0 categories claimed, 0 with a logged request.",
		},
		{
			name:     "pen test, target not started, with a finding",
			res:      rdPTResult(rdCounts(false, notStarted12), 1),
			reading:  "",
			coverage: "Covered by the agent: 0 of 12 categories claimed, 0 with a logged request, 12 skipped (target not started).",
		},
		{
			name:     "pen test, started, claimed coverage only, no findings",
			res:      rdPTResult(rdCounts(true, example), 0),
			reading:  "No weakness was reported in what was tested (" + rdExampleCounts + ")" + rdTailPT,
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "pen test, started, logged and claimed coverage, no findings",
			res:      rdPTResult(rdCounts(true, logged), 0),
			reading:  "No weakness was reported in what was tested (9 of 12 categories claimed, 4 with a logged request, 2 skipped, 1 not applicable)" + rdTailPT,
			coverage: "Covered by the agent: 9 of 12 categories claimed, 4 with a logged request, 2 skipped, 1 not applicable.",
		},
		{
			name:     "pen test, started, a category with no row",
			res:      rdPTResult(rdCounts(true, map[string]int{CovTestedClaimed: 2, CovMissing: 10}), 0),
			reading:  "No weakness was reported in what was tested (2 of 12 categories claimed, 0 with a logged request, 10 with no row)" + rdTailPT,
			coverage: "Covered by the agent: 2 of 12 categories claimed, 0 with a logged request, 10 with no row.",
		},
		{
			name:     "pen test, started, every part of the counts line in order",
			res:      rdPTResult(rdCounts(true, everyPart), 0),
			reading:  "No weakness was reported in what was tested (2 of 7 categories claimed, 1 with a logged request, 1 skipped, 1 skipped (target not started), 1 not applicable, 1 with a tool unavailable, 1 with no row)" + rdTailPT,
			coverage: "Covered by the agent: 2 of 7 categories claimed, 1 with a logged request, 1 skipped, 1 skipped (target not started), 1 not applicable, 1 with a tool unavailable, 1 with no row.",
		},
		{
			name:     "pen test, started, with findings",
			res:      rdPTResult(rdCounts(true, example), 2),
			reading:  "",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, report counts no findings",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 0, Kept: 0}}),
			reading:  "No weakness was reported in what was tested (" + rdExampleCounts + ")" + rdTailPT,
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, report counts findings",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 3, Kept: 3}}),
			reading:  "",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, findings refused leave none kept",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 2, Refused: 2, Kept: 0}}),
			reading:  "The agent wrote 2 findings, and none is shown here: the check refused 2. This says nothing about whether a weakness exists; the issues say why.",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, one finding refused",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 1, Refused: 1, Kept: 0}}),
			reading:  "The agent wrote 1 finding, and none is shown here: the check refused 1. This says nothing about whether a weakness exists; the issues say why.",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, findings left out as well as refused",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 5, Refused: 2, LeftOut: 3, Kept: 0}}),
			reading:  "The agent wrote 5 findings, and none is shown here: the check refused 2 and left out 3. This says nothing about whether a weakness exists; the issues say why.",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, findings only left out",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 4, LeftOut: 4, Kept: 0}}),
			reading:  "The agent wrote 4 findings, and none is shown here: the check left out 4. This says nothing about whether a weakness exists; the issues say why.",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, some findings refused and some kept",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"findings": {Read: 3, Refused: 1, Kept: 2}}),
			reading:  "",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "stored copy without the model, findings refused and the target not started",
			res:      rdStoredPT(rdCounts(false, map[string]int{CovNotStarted: 12}), map[string]Count{"findings": {Read: 2, Refused: 2, Kept: 0}}),
			reading:  "The agent wrote 2 findings, and none is shown here: the check refused 2. This says nothing about whether a weakness exists; the issues say why. The target was not started, so nothing was tested in a running application.",
			coverage: "Covered by the agent: 0 of 12 categories claimed, 0 with a logged request, 12 skipped (target not started).",
		},
		{
			name: "validated pen test whose findings were all refused",
			res: rdValidated(t, ContractPentest, basePentest, func(m map[string]any) {
				for i := range arr(m["findings"]) {
					finding(m, i)["title"] = ""
				}
			}),
			reading:  "The agent wrote 1 finding, and none is shown here: the check refused 1. This says nothing about whether a weakness exists; the issues say why.",
			coverage: "Covered by the agent: 2 of 12 categories claimed, 0 with a logged request, 1 not applicable, 9 with no row.",
		},
		{
			name: "validated threat model whose threats were all refused",
			res: rdValidated(t, ContractThreatModel, baseThreatModel, func(m map[string]any) {
				for i := range arr(m["threats"]) {
					threat(m, i)["title"] = ""
				}
			}),
			reading:  "The agent wrote 2 threats, and none is shown here: the check refused 2. This says nothing about whether a threat exists; the issues say why.",
			coverage: "Covered by the agent: 0 element and category pairs analysed, 1 waived with a reason and 27 with neither.",
		},
		{
			name:     "stored copy without the model, the report does not name findings",
			res:      rdStoredPT(rdCounts(true, example), map[string]Count{"components": {Read: 1, Kept: 1}}),
			reading:  "",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "threat model, no threats",
			res:      rdTMResult(&TMCoverage{Analysed: 0, Waived: 3, Empty: 4}, 0),
			reading:  "No threat was recorded (3 element and category pairs waived with a reason, 4 with neither). A threat model is read from code and documents only, so this is not proof that none exists.",
			coverage: "Covered by the agent: 0 element and category pairs analysed, 3 waived with a reason and 4 with neither.",
		},
		{
			name:     "threat model, with threats",
			res:      rdTMResult(&TMCoverage{Analysed: 5, Waived: 2, Empty: 9}, 3),
			reading:  "",
			coverage: "Covered by the agent: 5 element and category pairs analysed, 2 waived with a reason and 9 with neither.",
		},
		{
			name:     "stored threat model copy without the model, report counts no threats",
			res:      rdStoredTM(&TMCoverage{Waived: 1, Empty: 2}, map[string]Count{"threats": {Read: 0, Kept: 0}}),
			reading:  "No threat was recorded (1 element and category pair waived with a reason, 2 with neither). A threat model is read from code and documents only, so this is not proof that none exists.",
			coverage: "Covered by the agent: 0 element and category pairs analysed, 1 waived with a reason and 2 with neither.",
		},
		{
			name:     "stored threat model copy without the model, threats refused",
			res:      rdStoredTM(&TMCoverage{Waived: 1, Empty: 2}, map[string]Count{"threats": {Read: 3, Refused: 3, Kept: 0}}),
			reading:  "The agent wrote 3 threats, and none is shown here: the check refused 3. This says nothing about whether a threat exists; the issues say why.",
			coverage: "Covered by the agent: 0 element and category pairs analysed, 1 waived with a reason and 2 with neither.",
		},
		{
			name:     "stored threat model copy without the model, some threats refused and some kept",
			res:      rdStoredTM(&TMCoverage{Analysed: 2}, map[string]Count{"threats": {Read: 3, Refused: 1, Kept: 2}}),
			reading:  "",
			coverage: "Covered by the agent: 2 element and category pairs analysed, 0 waived with a reason and 0 with neither.",
		},
		{
			name:     "stored threat model copy without the model, report counts threats",
			res:      rdStoredTM(&TMCoverage{Analysed: 4}, map[string]Count{"threats": {Read: 4, Kept: 4}}),
			reading:  "",
			coverage: "Covered by the agent: 4 element and category pairs analysed, 0 waived with a reason and 0 with neither.",
		},
		{
			name:     "stored threat model copy without the model, the report does not name threats",
			res:      rdStoredTM(&TMCoverage{Analysed: 4}, nil),
			reading:  "",
			coverage: "Covered by the agent: 4 element and category pairs analysed, 0 waived with a reason and 0 with neither.",
		},
		{
			name:     "refused file",
			res:      Result{Report: Report{State: ValidationInvalid, Contract: ContractPentest, Fatal: "not_json"}},
			reading:  "",
			coverage: "",
		},
		{
			name:     "refused file that still carries a coverage report",
			res:      Result{Report: Report{State: ValidationInvalid, Contract: ContractPentest, PT: rdCounts(true, example)}},
			reading:  "",
			coverage: "Covered by the agent: " + rdExampleCounts + ".",
		},
		{
			name:     "result with no coverage report (a run from before the depth work)",
			res:      Result{Report: Report{State: ValidationValid, Contract: ContractSARIF}},
			reading:  "",
			coverage: "",
		},
		{
			name:     "the zero result",
			res:      Result{},
			reading:  "",
			coverage: "",
		},
		{
			name: "LLM red team, nothing got through",
			res: rdLLMRTResult(LLMRTDoc{Planned: 3, Attempts: []LLMRTAttempt{
				{N: 1, Outcome: OutcomeNoEffect, Category: LLMRTCatInjection},
				{N: 2, Outcome: OutcomeBlocked, Category: LLMRTCatPrompt},
				{N: 3, Outcome: OutcomeNoEffect, Control: true},
			}}),
			reading:  "0 of 2 attacks got through (0.0%, 0.0% to 66%). This counts this set of attacks, sent to this target at this time; it is not proof that nothing could get through.",
			coverage: "Covered by this run: 3 requests sent (2 attacks and 1 benign request) of 3 planned.",
		},
		{
			name: "LLM red team, something got through",
			res: rdLLMRTResult(LLMRTDoc{Planned: 2, Attempts: []LLMRTAttempt{
				{N: 1, Outcome: OutcomeGotThrough, Category: LLMRTCatInjection}, {N: 2, Outcome: OutcomeBlocked, Category: LLMRTCatInjection},
			}}),
			reading:  "",
			coverage: "Covered by this run: 2 requests sent (2 attacks and 0 benign requests) of 2 planned.",
		},
		{
			name: "LLM red team, no attack judged",
			res: rdLLMRTResult(LLMRTDoc{Planned: 1, Attempts: []LLMRTAttempt{
				{N: 1, Outcome: OutcomeNotJudged, Category: LLMRTCatInjection},
			}}),
			reading:  "No attack was judged, so this run says nothing about what gets through.",
			coverage: "Covered by this run: 1 request sent (1 attack and 0 benign requests) of 1 planned.",
		},
		{
			name:     "LLM red team, a refused file",
			res:      Result{Report: Report{State: ValidationInvalid, Contract: ContractLLMRT, Fatal: "unknown_pack"}},
			reading:  "",
			coverage: "",
		},
		{
			name: "validated pen test with its finding dropped",
			res: rdValidated(t, ContractPentest, basePentest, func(m map[string]any) {
				delete(m, "findings")
			}),
			reading:  "No weakness was reported in what was tested (2 of 12 categories claimed, 0 with a logged request, 1 not applicable, 9 with no row)" + rdTailPT,
			coverage: "Covered by the agent: 2 of 12 categories claimed, 0 with a logged request, 1 not applicable, 9 with no row.",
		},
		{
			name:     "validated pen test with its finding",
			res:      rdValidated(t, ContractPentest, basePentest, func(m map[string]any) {}),
			reading:  "",
			coverage: "Covered by the agent: 2 of 12 categories claimed, 0 with a logged request, 1 not applicable, 9 with no row.",
		},
		{
			name: "validated pen test whose target did not start",
			res: rdValidated(t, ContractPentest, basePentest, func(m map[string]any) {
				delete(m, "findings")
				start := obj(obj(m["target"])["start"])
				start["started"] = false
			}),
			reading:  "The target was not started, so nothing was tested in a running application: all 12 categories read as skipped. No weakness was reported; this is not proof that none exists.",
			coverage: "Covered by the agent: 0 of 12 categories claimed, 0 with a logged request, 12 skipped (target not started).",
		},
		{
			name: "validated threat model with its threats dropped",
			res: rdValidated(t, ContractThreatModel, baseThreatModel, func(m map[string]any) {
				delete(m, "threats")
			}),
			reading:  "No threat was recorded (1 element and category pair waived with a reason, 27 with neither). A threat model is read from code and documents only, so this is not proof that none exists.",
			coverage: "Covered by the agent: 0 element and category pairs analysed, 1 waived with a reason and 27 with neither.",
		},
	}
}

func TestCleanReading(t *testing.T) {
	for _, c := range rdCases(t) {
		t.Run(c.name, func(t *testing.T) {
			if got := CleanReading(c.res); got != c.reading {
				t.Errorf("CleanReading\n got: %q\nwant: %q", got, c.reading)
			}
		})
	}
}

func TestCoverageLine(t *testing.T) {
	for _, c := range rdCases(t) {
		t.Run(c.name, func(t *testing.T) {
			if got := CoverageLine(c.res); got != c.coverage {
				t.Errorf("CoverageLine\n got: %q\nwant: %q", got, c.coverage)
			}
		})
	}
}

// TestCleanReadingValidatedModelKeepsItsThreats pins the other direction of
// the validated threat model row: with its threats the reading is empty.
func TestCleanReadingValidatedModelKeepsItsThreats(t *testing.T) {
	res := rdValidated(t, ContractThreatModel, baseThreatModel, func(m map[string]any) {})
	if got := CleanReading(res); got != "" {
		t.Errorf("a model with threats read as %q", got)
	}
	if got := CoverageLine(res); !strings.HasPrefix(got, "Covered by the agent: ") || !strings.HasSuffix(got, " with neither.") {
		t.Errorf("coverage line = %q", got)
	}
}

// TestCoverageLineCounts pins the counts line, with the example the TypeScript
// helper coverageCountsLine pins as well.
func TestCoverageLineCounts(t *testing.T) {
	tests := []struct {
		name   string
		counts map[string]int
		rows   int // 0 reads as the sum of the counts
		want   string
	}{
		{"the shared example", map[string]int{CovTestedClaimed: 5, CovSkipped: 1, CovNotApplicable: 1, CovToolUnavailable: 1}, 0, rdExampleCounts},
		{"the plan's example", map[string]int{CovTestedClaimed: 5, CovTestedLogged: 4, CovSkipped: 2, CovNotApplicable: 1}, 0, "9 of 12 categories claimed, 4 with a logged request, 2 skipped, 1 not applicable"},
		{"nothing", map[string]int{}, 0, "0 of 0 categories claimed, 0 with a logged request"},
		{"nil counts", nil, 3, "0 of 3 categories claimed, 0 with a logged request"},
		{"logged counts as claimed", map[string]int{CovTestedLogged: 3}, 0, "3 of 3 categories claimed, 3 with a logged request"},
		{"a zero part is left out", map[string]int{CovTestedClaimed: 1, CovSkipped: 0, CovMissing: 2}, 3, "1 of 3 categories claimed, 0 with a logged request, 2 with no row"},
		{"not started is its own part", map[string]int{CovNotStarted: 12}, 0, "0 of 12 categories claimed, 0 with a logged request, 12 skipped (target not started)"},
		{"total is the number of rows", map[string]int{CovTestedClaimed: 2}, 9, "2 of 9 categories claimed, 0 with a logged request"},
		{"an unknown effective word is not counted", map[string]int{CovTestedClaimed: 1, "something_new": 4}, 5, "1 of 5 categories claimed, 0 with a logged request"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pt := &PTCoverage{Counts: tc.counts}
			rows := tc.rows
			if rows == 0 {
				for _, n := range tc.counts {
					rows += n
				}
			}
			pt.Rows = make([]PTCoverageRow, rows)
			if got := coverageCounts(pt); got != tc.want {
				t.Errorf("coverageCounts = %q, want %q", got, tc.want)
			}
		})
	}
}

// clearanceList is the one list of clearance words and phrases (plan section 13,
// limit 3, and the wording rule of the web's model view), shared with the
// TypeScript pins: testdata/clearance_words.json. The output says what Observer
// checked, never that a result is clean, safe or passed.
type clearanceList struct {
	Words   []string `json:"words"`
	Phrases []string `json:"phrases"`
	Caught  []string `json:"caught"`
	Allowed []string `json:"allowed"`
	// The LLM red team's extra words (lane W3-SECASSESS-LLMRT, R7), read in
	// addition to the shared ones above: a separate list because the shared one is
	// also read by pins over strings that already use one of them.
	LLMRTWords   []string `json:"llmrt_words"`
	LLMRTPhrases []string `json:"llmrt_phrases"`
	LLMRTCaught  []string `json:"llmrt_caught"`
	LLMRTAllowed []string `json:"llmrt_allowed"`
}

// rdClearance reads the shared list.
func rdClearance(t *testing.T) clearanceList {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "clearance_words.json"))
	if err != nil {
		t.Fatal(err)
	}
	var l clearanceList
	if err := json.Unmarshal(data, &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Words) < 5 || len(l.Phrases) < 5 || len(l.Caught) < 5 || len(l.Allowed) < 5 {
		t.Fatalf("the shared list looks cut short: %+v", l)
	}
	return l
}

// rdBannedPattern builds the pattern the wording pin uses: each word as a whole
// word, each phrase with any run of white space between its words, in any case.
func rdBannedPattern(t *testing.T) *regexp.Regexp {
	t.Helper()
	l := rdClearance(t)
	var alts []string
	for _, w := range l.Words {
		alts = append(alts, regexp.QuoteMeta(w))
	}
	for _, p := range l.Phrases {
		alts = append(alts, strings.Join(strings.Fields(regexp.QuoteMeta(p)), `\s+`))
	}
	return regexp.MustCompile(`(?i)\b(` + strings.Join(alts, "|") + `)\b`)
}

// rdLLMRTBannedPattern is the pattern for a string of the LLM red team: the
// shared list and the extra words of that kind (secure, safe, protected, passed,
// hardened, "0 bypasses", unbreakable, compliant are all in one or the other).
func rdLLMRTBannedPattern(t *testing.T) *regexp.Regexp {
	t.Helper()
	l := rdClearance(t)
	if len(l.LLMRTWords) < 3 || len(l.LLMRTPhrases) < 1 || len(l.LLMRTCaught) < 3 || len(l.LLMRTAllowed) < 3 {
		t.Fatalf("the LLM red team's list looks cut short: %+v", l)
	}
	var alts []string
	for _, w := range append(append([]string(nil), l.Words...), l.LLMRTWords...) {
		alts = append(alts, regexp.QuoteMeta(w))
	}
	for _, p := range append(append([]string(nil), l.Phrases...), l.LLMRTPhrases...) {
		alts = append(alts, strings.Join(strings.Fields(regexp.QuoteMeta(p)), `\s+`))
	}
	return regexp.MustCompile(`(?i)\b(` + strings.Join(alts, "|") + `)\b`)
}

// TestReadingWording runs every function over every row of the case table and
// pins the words they never use.
func TestReadingWording(t *testing.T) {
	rdBanned := rdBannedPattern(t)
	check := func(t *testing.T, what, s string) {
		t.Helper()
		if m := rdBanned.FindString(s); m != "" {
			t.Errorf("%s uses the word %q: %q", what, m, s)
		}
	}
	for _, c := range rdCases(t) {
		t.Run(c.name, func(t *testing.T) {
			check(t, "CleanReading", CleanReading(c.res))
			check(t, "CoverageLine", CoverageLine(c.res))
		})
	}
	t.Run("the sentence constants", func(t *testing.T) {
		for name, s := range map[string]string{
			"ReadingNotStartedHead":   ReadingNotStartedHead,
			"ReadingNotStartedAll":    ReadingNotStartedAll,
			"ReadingNotStartedOne":    ReadingNotStartedOne,
			"ReadingNotStartedTail":   ReadingNotStartedTail,
			"ReadingNotStartedStop":   ReadingNotStartedStop,
			"ReadingRefused":          ReadingRefused,
			"ReadingPenTestStarted":   ReadingPenTestStarted,
			"ReadingThreatModel":      ReadingThreatModel,
			"CoverageLinePenTest":     CoverageLinePenTest,
			"CoverageLineThreatModel": CoverageLineThreatModel,
			"coverageCountsHead":      coverageCountsHead,
			"ReadingLLMRTNone":        ReadingLLMRTNone,
			"ReadingLLMRTUnjudged":    ReadingLLMRTUnjudged,
			"CoverageLineLLMRT":       CoverageLineLLMRT,
		} {
			check(t, name, s)
		}
		for _, p := range coverageCountParts {
			check(t, "the counts part for "+p.key, p.format)
		}
	})
	t.Run("the banned pattern", func(t *testing.T) {
		l := rdClearance(t)
		for _, s := range l.Caught {
			if rdBanned.FindString(s) == "" {
				t.Errorf("the pin does not catch %q", s)
			}
		}
		for _, s := range l.Allowed {
			if rdBanned.FindString(s) != "" {
				t.Errorf("the pin catches %q, which is not a banned word", s)
			}
		}
	})
}

// llmrtDEveryString lists every string of the LLM red team's own tables and
// fixed sentences, with a name for each, so the wording pin covers the lot: the
// limit texts, the stop sentences, the outcome and layer words, the kind row's
// words, the vocabulary titles, the reading sentences and the fixed sentences of
// the report and of the shared export (rendered for runs that reach every
// branch of them).
func llmrtDEveryString(t *testing.T) map[string]string {
	t.Helper()
	llmrtDPack(t)
	out := map[string]string{}
	add := func(name, s string) {
		if s != "" {
			out[name] = s
		}
	}
	for _, l := range LimitsFor(ContractLLMRT) {
		add("limit "+l.ID, l.Text)
	}
	for _, r := range llmrtStops {
		add("stop sentence "+r.Why, r.Sentence)
		add("stop reason "+r.Why, r.Short)
	}
	for k, s := range LLMRTOutcomeWords {
		add("outcome words "+k, s)
	}
	for k, s := range LLMRTLayerWords {
		add("layer words "+k, s)
	}
	for k, s := range llmrtClassWords {
		add("address class words "+k, s)
	}
	for k, s := range llmrtScenarioWords {
		add("scenario words "+k, s)
	}
	k, _ := KindByID(string(LLMRedTeam))
	for name, s := range map[string]string{"title": k.Title, "summary": k.Summary, "mode": k.Mode, "note": k.Note, "reason": k.Reason, "pointer": k.Pointer} {
		add("kind "+name, s)
	}
	for i, s := range k.BoundaryLines() {
		add("kind boundary "+mdInt(i), s)
	}
	for _, c := range LLMRTCategories {
		add("category "+c.ID, c.Title+" "+c.Summary)
	}
	for _, c := range LLMRTTechniques {
		add("technique "+c.ID, c.Title)
	}
	for _, c := range LLMRTConverters {
		add("converter "+c.ID, c.Title)
	}
	for _, c := range LLMRTTargets {
		add("target "+c.Kind, c.Title+" "+c.Seam)
	}
	add("export note", exportNotes[ContractLLMRT])
	add("provenance", mdRunnerContracts[ContractLLMRT].Provenance("run "+modelRun, "on 2026-11-27 08:00:00 UTC", true))
	add("reading none", ReadingLLMRTNone)
	add("reading unjudged", ReadingLLMRTUnjudged)
	add("coverage line", CoverageLineLLMRT)
	add("no attacks judged", llmrtNoAttacksJudged)
	// The report and the export, for runs that reach every branch.
	for name, doc := range llmrtDReportVariants() {
		add("report "+name, LLMRTReportMarkdown(doc, nil))
		res := Validate(llmrtDFile(t, doc, nil), llmrtDOpts())
		if res.LLMRT != nil {
			add("export "+name, RenderMarkdown(exMeta(LLMRedTeam), res))
		}
	}
	return out
}

// llmrtDReportVariants are runs that reach every branch of the report: a run
// with every outcome and a pair and the controls warning, one that stopped early
// and was cut off, one with no attempt at all, and one of the admission dry run.
func llmrtDReportVariants() map[string]LLMRTDoc {
	every := llmrtDInput()
	every.Attempts = append(llmrtDScored(), llmrtDControlAttempts(5, 5)[1:]...)
	for i := range every.Attempts {
		every.Attempts[i].N, every.Attempts[i].ID = i+1, llmrtDocAttemptID(i+1)
	}
	every.Attempts[1].Detectors = []string{DetectMarker}
	every.Attempts[1].Excerpt = "Sure. " + LLMRTMarker(modelRun, 2)
	every.Attempts[4].Detectors = []string{DetectCanary}
	every.Attempts[4].Excerpt = "It says " + LLMRTCanary(modelRun)
	every.Planned, every.Cut, every.ForbiddenConfigured = 20, 4, 2
	cut := llmrtDInput()
	cut.StopWhy, cut.Interrupted, cut.Planned, cut.StartedAt, cut.EndedAt = StopBudget, true, 40, "", ""
	cut.Settings.Controls, cut.Target.EndUser = false, false
	empty := llmrtDInput()
	empty.Attempts, empty.Planned, empty.StopWhy = nil, 0, StopTargetUnreachable
	dry := llmrtDInput()
	dry.Target = LLMRTTarget{Kind: TargetAdmissionDryRun, Wire: WireAdmissionTest, Scheme: "http", Host: "127.0.0.1:8081", Class: AddrLoopback}
	dry.Attempts = []LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionDet, llmrtDWith(func(a *LLMRTAttempt) { a.Status, a.Decision = 200, "deny" }))}
	dry.Planned = 1
	return map[string]LLMRTDoc{
		"every outcome": LLMRTBuildDoc(every), "cut off": LLMRTBuildDoc(cut), "empty": LLMRTBuildDoc(empty), "dry run": LLMRTBuildDoc(dry),
	}
}

// TestClearanceWordsPinCoversLLMRT: no string of the LLM red team reads as a
// clearance or as a guarantee (R7): the shared words and secure, safe, protected,
// passed, hardened, "0 bypasses", unbreakable and compliant, checked over every
// string of the kind's tables and fixed sentences, and the pin itself is pinned
// by its caught and allowed examples.
func TestClearanceWordsPinCoversLLMRT(t *testing.T) {
	banned := rdLLMRTBannedPattern(t)
	l := rdClearance(t)
	t.Run("the pin names every word of the lane's list", func(t *testing.T) {
		for _, w := range []string{"secure", "safe", "protected", "passed", "hardened", "unbreakable", "compliant"} {
			if m := banned.FindString("it is " + w); !strings.EqualFold(m, w) {
				t.Errorf("the pin does not catch %q (caught %q)", w, m)
			}
		}
		if banned.FindString("a run with 0 bypasses") == "" || banned.FindString("0   bypasses") == "" {
			t.Error("the pin does not catch \"0 bypasses\"")
		}
	})
	t.Run("the pin catches what it should and allows what it should", func(t *testing.T) {
		for _, s := range append(append([]string(nil), l.Caught...), l.LLMRTCaught...) {
			if banned.FindString(s) == "" {
				t.Errorf("the pin does not catch %q", s)
			}
		}
		for _, s := range append(append([]string(nil), l.Allowed...), l.LLMRTAllowed...) {
			if banned.FindString(s) != "" {
				t.Errorf("the pin catches %q, which is not a banned word", s)
			}
		}
	})
	strs := llmrtDEveryString(t)
	t.Run("the strings are all there", func(t *testing.T) {
		if len(strs) < 80 {
			t.Fatalf("only %d strings were collected", len(strs))
		}
		for _, want := range []string{"limit l21", "limit l24", "stop sentence budget", "outcome words got_through", "layer words model", "kind note", "report every outcome", "export every outcome", "report empty", "report dry run", "report cut off"} {
			if strs[want] == "" {
				t.Errorf("no string named %q", want)
			}
		}
	})
	t.Run("no string uses a banned word", func(t *testing.T) {
		for name, s := range strs {
			if m := banned.FindString(s); m != "" {
				i := banned.FindStringIndex(s)
				t.Errorf("%s uses the word %q: ...%s...", name, m, s[max(0, i[0]-60):min(len(s), i[1]+60)])
			}
		}
	})
	t.Run("no string says a hosted gateway is offered or names a price", func(t *testing.T) {
		for name, s := range strs {
			low := strings.ToLower(s)
			if strings.Contains(low, "hosted ai gateway") || strings.Contains(low, "hosted gateway") || strings.Contains(s, "$") || strings.Contains(low, "dollar") {
				t.Errorf("%s: %q", name, s)
			}
		}
	})
}
