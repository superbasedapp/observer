package secassess

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// unscannedSarif is the part of a findings.sarif the incomplete marker lives in.
type unscannedSarif struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful *bool `json:"executionSuccessful"`
			Notifications       []struct {
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"toolExecutionNotifications"`
		} `json:"invocations"`
		Results []json.RawMessage `json:"results"`
	} `json:"runs"`
}

func decodeUnscannedSarif(t *testing.T, data []byte) unscannedSarif {
	t.Helper()
	var d unscannedSarif
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, data)
	}
	return d
}

// incompleteSteps is a run whose two steps each kept findings, so the file has two runs.
func incompleteSteps() []BoxStepResult {
	return []BoxStepResult{
		{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: boxFindings(2)},
		{Step: BoxSCA, Status: BoxStatusFound, Engine: "osv-scanner", Findings: []BoxFinding{
			{Step: BoxSCA, RuleID: "GHSA-1", Path: "go.mod", Level: "error", Message: "m"},
			{Step: BoxSCA, RuleID: "GHSA-2", Path: "requirements.txt", Level: "error", Message: "m"},
		}},
	}
}

// threeUnscanned holds one file of each of the two kinds of name, a backslash, a control
// character and DEL, as the unpack keeps them (spelled out).
func threeUnscanned() BoxUnscanned {
	return NewBoxUnscanned(3, []BoxUnscannedFile{
		{Name: BoxUnscannedName("src/e\x7ff.py"), Why: BoxUnscannedControl},
		{Name: BoxUnscannedName("src/a\\b.py"), Why: BoxUnscannedBackslash},
		{Name: BoxUnscannedName("src/c\x01d.py"), Why: BoxUnscannedControl},
	})
}

// A findings file of an assessment with files that were not scanned says so in every run:
// the invocation did not succeed and one warning gives the count, the reason and the
// spelled-out names, in name order, with no raw character in it.
func TestBoxSARIFSaysAnIncompleteAssessmentIsIncomplete(t *testing.T) {
	u := threeUnscanned()
	data, total, bad := BoxSARIF(incompleteSteps(), &u)
	if total != 4 || bad != 0 {
		t.Fatalf("wrote %d (unwritable %d), want 4", total, bad)
	}
	d := decodeUnscannedSarif(t, data)
	if len(d.Runs) != 2 {
		t.Fatalf("%d runs, want 2", len(d.Runs))
	}
	for _, run := range d.Runs {
		if len(run.Invocations) != 1 {
			t.Fatalf("run %s holds %d invocations, want 1", run.Tool.Driver.Name, len(run.Invocations))
		}
		inv := run.Invocations[0]
		if inv.ExecutionSuccessful == nil || *inv.ExecutionSuccessful {
			t.Fatalf("run %s: executionSuccessful = %v, want false and present", run.Tool.Driver.Name, inv.ExecutionSuccessful)
		}
		if len(inv.Notifications) != 1 || inv.Notifications[0].Level != "warning" {
			t.Fatalf("run %s: notifications = %+v, want one warning", run.Tool.Driver.Name, inv.Notifications)
		}
		text := inv.Notifications[0].Message.Text
		for _, want := range []string{
			"The assessment is incomplete: 3 files of the repository were not scanned.",
			"a result of no findings says nothing about them",
			"- src/a<U+005C>b.py: its name holds a backslash.",
			"- src/c<U+0001>d.py: its name holds a control character or DEL.",
			"- src/e<U+007F>f.py: its name holds a control character or DEL.",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("run %s: the warning lacks %q:\n%s", run.Tool.Driver.Name, want, text)
			}
		}
		if strings.ContainsAny(text, "\\\x01\x7f`") {
			t.Errorf("run %s: a raw character reached the warning: %q", run.Tool.Driver.Name, text)
		}
		a, c, e := strings.Index(text, "src/a"), strings.Index(text, "src/c"), strings.Index(text, "src/e")
		if !(a >= 0 && a < c && c < e) {
			t.Errorf("run %s: the names are not in name order (%d, %d, %d):\n%s", run.Tool.Driver.Name, a, c, e, text)
		}
		if strings.Contains(text, "Only the first") {
			t.Errorf("run %s: a list that holds every name carries the cut note:\n%s", run.Tool.Driver.Name, text)
		}
	}
}

// The marker leaves the findings as they are: the same runs, rules and results, the same
// counts. Only the invocation is added.
func TestBoxSARIFMarkerLeavesTheFindingsAsTheyAre(t *testing.T) {
	u := threeUnscanned()
	plain, pTotal, pBad := BoxSARIF(incompleteSteps(), nil)
	marked, mTotal, mBad := BoxSARIF(incompleteSteps(), &u)
	if pTotal != mTotal || pBad != mBad {
		t.Fatalf("counts changed: %d/%d -> %d/%d", pTotal, pBad, mTotal, mBad)
	}
	var a, b map[string]any
	if err := json.Unmarshal(plain, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(marked, &b); err != nil {
		t.Fatal(err)
	}
	for _, run := range b["runs"].([]any) {
		m := run.(map[string]any)
		if _, ok := m["invocations"]; !ok {
			t.Fatalf("a run has no invocations: %v", m["tool"])
		}
		delete(m, "invocations")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("the findings changed:\nplain:  %s\nmarked: %s", plain, marked)
	}
}

// A run with none is byte for byte what it was: no invocation, no executionSuccessful, no
// notification, whether the value is nil, empty or counts nothing.
func TestBoxSARIFWithNoUnscannedFilesIsUnchanged(t *testing.T) {
	steps := []BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: []BoxFinding{
		{Step: BoxSAST, RuleID: "r1", Path: "a.go", Line: 3, Level: "warning", Message: "m"},
	}}}
	const want = `{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"opengrep","rules":[{"id":"r1"}]}},` +
		`"results":[{"ruleId":"r1","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3}}}]}]}]}`
	for name, u := range map[string]*BoxUnscanned{
		"nil":                 nil,
		"empty":               {},
		"names without count": {Files: []BoxUnscannedFile{{Name: "a", Why: BoxUnscannedBackslash}}},
	} {
		t.Run(name, func(t *testing.T) {
			data, total, bad := BoxSARIF(steps, u)
			if total != 1 || bad != 0 {
				t.Fatalf("wrote %d (unwritable %d)", total, bad)
			}
			if string(data) != want {
				t.Fatalf("the file changed:\n got: %s\nwant: %s", data, want)
			}
			for _, not := range []string{"invocations", "executionSuccessful", "toolExecutionNotifications"} {
				if strings.Contains(string(data), not) {
					t.Errorf("the file says %q", not)
				}
			}
		})
	}
}

// The list holds at most BoxUnscannedKeep names however many the caller hands in, and a
// shorter list says so; the count is the whole number. One file reads in the singular.
func TestBoxSARIFListsAtMostTheKeptNames(t *testing.T) {
	text := func(u BoxUnscanned) string {
		t.Helper()
		data, _, _ := BoxSARIF(incompleteSteps()[:1], &u)
		d := decodeUnscannedSarif(t, data)
		return d.Runs[0].Invocations[0].Notifications[0].Message.Text
	}
	t.Run("past the bound", func(t *testing.T) {
		files := make([]BoxUnscannedFile, 0, BoxUnscannedKeep+100)
		for i := range BoxUnscannedKeep + 100 {
			files = append(files, BoxUnscannedFile{Name: fmt.Sprintf("d/f%04d\\x", i), Why: BoxUnscannedBackslash})
		}
		s := text(BoxUnscanned{Total: 700, Files: files})
		if got := strings.Count(s, "\n- "); got != BoxUnscannedKeep {
			t.Errorf("%d names listed, want %d", got, BoxUnscannedKeep)
		}
		for _, want := range []string{
			"The assessment is incomplete: 700 files of the repository were not scanned.",
			"Only the first 500 are listed by name; the other 200 are counted and not named.",
			"d/f0000<U+005C>x",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("the warning lacks %q", want)
			}
		}
		if strings.Contains(s, "d/f0500") {
			t.Errorf("a name past the bound is listed")
		}
	})
	t.Run("names fewer than the count", func(t *testing.T) {
		s := text(NewBoxUnscanned(40, []BoxUnscannedFile{{Name: "a\\b", Why: BoxUnscannedBackslash}}))
		if !strings.Contains(s, "40 files of the repository were not scanned") || !strings.Contains(s, "Only the first 1 are listed by name; the other 39 are counted and not named.") {
			t.Errorf("the count or the note is wrong:\n%s", s)
		}
	})
	t.Run("one file", func(t *testing.T) {
		s := text(NewBoxUnscanned(1, []BoxUnscannedFile{{Name: "a\\b", Why: BoxUnscannedBackslash}}))
		if !strings.Contains(s, "1 file of the repository was not scanned") || strings.Contains(s, "Only the first") {
			t.Errorf("the singular is wrong:\n%s", s)
		}
	})
}

// An incomplete assessment that kept no finding still writes the file: one run with an empty
// results array (not null) and the invocation and warning a file with findings carries, so a
// consumer that finds no file does not read "nothing found".
func TestBoxSARIFIncompleteWithNoFindingStillWritesTheFile(t *testing.T) {
	u := threeUnscanned()
	withFindings, _, _ := BoxSARIF(incompleteSteps()[:1], &u)
	wantText := decodeUnscannedSarif(t, withFindings).Runs[0].Invocations[0].Notifications[0].Message.Text
	for name, steps := range map[string][]BoxStepResult{
		"a step that reported nothing": {{Step: BoxSAST, Status: BoxStatusNoneReported, Engine: "opengrep"}},
		"a step that did not run":      {{Step: BoxSAST, Status: BoxStatusNotRun, Reason: "cancelled"}},
		"no step":                      nil,
	} {
		t.Run(name, func(t *testing.T) {
			data, total, bad := BoxSARIF(steps, &u)
			if data == nil || total != 0 || bad != 0 {
				t.Fatalf("data %q, total %d, unwritable %d", data, total, bad)
			}
			if !strings.Contains(string(data), `"results":[]`) {
				t.Fatalf("results is not an empty array:\n%s", data)
			}
			d := decodeUnscannedSarif(t, data)
			if len(d.Runs) != 1 || len(d.Runs[0].Results) != 0 || len(d.Runs[0].Invocations) != 1 {
				t.Fatalf("runs: %+v", d.Runs)
			}
			inv := d.Runs[0].Invocations[0]
			if inv.ExecutionSuccessful == nil || *inv.ExecutionSuccessful || len(inv.Notifications) != 1 || inv.Notifications[0].Level != "warning" {
				t.Fatalf("invocation: %+v", inv)
			}
			if inv.Notifications[0].Message.Text != wantText {
				t.Errorf("the warning differs from the one a file with findings carries:\n%s", inv.Notifications[0].Message.Text)
			}
		})
	}
	t.Run("a finding that cannot be written is still counted", func(t *testing.T) {
		data, total, bad := BoxSARIF([]BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: []BoxFinding{{Step: BoxSAST, Path: "a.go"}}}}, &u)
		if data == nil || total != 0 || bad != 1 {
			t.Fatalf("data %q, total %d, unwritable %d", data, total, bad)
		}
	})
}

// A complete run that kept no finding writes no file, as it always did, whatever the value
// that says nothing was left out.
func TestBoxSARIFCompleteWithNoFindingWritesNoFile(t *testing.T) {
	steps := []BoxStepResult{{Step: BoxSAST, Status: BoxStatusNoneReported, Engine: "opengrep"}}
	for name, u := range map[string]*BoxUnscanned{
		"nil":                 nil,
		"empty":               {},
		"names without count": {Files: []BoxUnscannedFile{{Name: "a", Why: BoxUnscannedBackslash}}},
	} {
		t.Run(name, func(t *testing.T) {
			if data, total, bad := BoxSARIF(steps, u); data != nil || total != 0 || bad != 0 {
				t.Fatalf("data %q, total %d, unwritable %d", data, total, bad)
			}
		})
	}
	t.Run("a finding that cannot be written is still counted", func(t *testing.T) {
		data, total, bad := BoxSARIF([]BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: []BoxFinding{{Step: BoxSAST, Path: "a.go"}}}}, nil)
		if data != nil || total != 0 || bad != 1 {
			t.Fatalf("data %q, total %d, unwritable %d", data, total, bad)
		}
	})
}

// The preparation tells a file with no result at all from one whose results were all refused or
// could not be read, which is what lets the import take the first and refuse the others.
func TestPrepareSARIFTellsAnEmptyFileFromARefusedOne(t *testing.T) {
	u := threeUnscanned()
	data, _, _ := BoxSARIF(nil, &u)
	p, err := PrepareSARIF(data, BoxAssessment, testRun)
	if !errors.Is(err, ErrNoPreparable) || !p.HoldsNoResult() {
		t.Fatalf("the empty file: %v, holds no result %v", err, p.HoldsNoResult())
	}
	for name, results := range map[string]string{
		"every result refused": `[{"ruleId":"r","message":{"text":"m"}}]`,
		"a result not read":    `[5]`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":` + results + `}]}`
			p, err := PrepareSARIF([]byte(doc), BoxAssessment, testRun)
			if !errors.Is(err, ErrNoPreparable) || p.HoldsNoResult() {
				t.Fatalf("%v, holds no result %v (refused %v, dropped %d)", err, p.HoldsNoResult(), p.Refused, p.Dropped)
			}
		})
	}
}

// The import takes the file as it did: it is accepted, every finding is kept, and what it
// hands on carries none of the marker (the import keeps a rule id, a level, a place and
// a fingerprint, nothing else). A file with the widest names the unpack can keep stays far
// below the size the import accepts.
func TestPrepareSARIFAcceptsAnIncompleteBoxFile(t *testing.T) {
	u := threeUnscanned()
	plainData, plainTotal, _ := BoxSARIF(incompleteSteps(), nil)
	plain, err := PrepareSARIF(plainData, BoxAssessment, testRun)
	if err != nil {
		t.Fatal(err)
	}
	data, total, _ := BoxSARIF(incompleteSteps(), &u)
	p, err := PrepareSARIF(data, BoxAssessment, testRun)
	if err != nil {
		t.Fatalf("the import refuses an incomplete file: %v", err)
	}
	if p.Kept != total || p.Kept != plainTotal || p.Kept != plain.Kept || p.Dropped != 0 || p.Truncated || len(p.Refused) != 0 {
		t.Fatalf("kept %d (plain %d, written %d), dropped %d, truncated %v, refused %v", p.Kept, plain.Kept, total, p.Dropped, p.Truncated, p.Refused)
	}
	if got := len(decodePrepared(t, p.Data)); got != total {
		t.Fatalf("the prepared document holds %d results, want %d", got, total)
	}
	for _, not := range []string{"executionSuccessful", "toolExecutionNotifications", "not scanned", "src/a"} {
		if strings.Contains(string(p.Data), not) {
			t.Errorf("the prepared document carries %q", not)
		}
	}

	t.Run("widest names", func(t *testing.T) {
		files := make([]BoxUnscannedFile, 0, BoxUnscannedKeep)
		for i := range BoxUnscannedKeep {
			files = append(files, BoxUnscannedFile{Name: BoxUnscannedName(fmt.Sprintf("%04d/", i) + strings.Repeat("\x01", 300)), Why: BoxUnscannedControl})
		}
		wide := NewBoxUnscanned(5000, files)
		steps := []BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: boxFindings(1500)}, incompleteSteps()[1]}
		data, total, _ := BoxSARIF(steps, &wide)
		if len(data) >= MaxSARIFBytes/4 {
			t.Fatalf("the file is %d bytes: too close to the %d the import accepts", len(data), MaxSARIFBytes)
		}
		p, err := PrepareSARIF(data, BoxAssessment, testRun)
		if err != nil || p.Kept != total || total != 1502 {
			t.Fatalf("kept %d of %d (err %v)", p.Kept, total, err)
		}
	})
}

// The step that drops what a local scan already holds keeps the marker on the runs it
// leaves, and a file it narrows is still taken whole by the import.
func TestBoxDropKnownKeepsTheIncompleteMarker(t *testing.T) {
	u := threeUnscanned()
	data, _, _ := BoxSARIF(incompleteSteps(), &u)
	left, dropped := BoxDropKnown(data, []BoxKnown{{Step: BoxSCA, RuleID: "GHSA-1", Path: "go.mod"}})
	if dropped != 1 {
		t.Fatalf("dropped %d, want 1", dropped)
	}
	d := decodeUnscannedSarif(t, left)
	if len(d.Runs) != 2 {
		t.Fatalf("%d runs left, want 2", len(d.Runs))
	}
	for _, run := range d.Runs {
		if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful == nil || *run.Invocations[0].ExecutionSuccessful || len(run.Invocations[0].Notifications) != 1 {
			t.Errorf("run %s lost the marker: %+v", run.Tool.Driver.Name, run.Invocations)
		}
	}
	p, err := PrepareSARIF(left, BoxAssessment, testRun)
	if err != nil || p.Kept != 3 {
		t.Fatalf("kept %d (err %v), want 3", p.Kept, err)
	}

	// Every result of one run held: that run goes, the other keeps its marker.
	left, dropped = BoxDropKnown(data, []BoxKnown{{Step: BoxSCA, RuleID: "GHSA-1", Path: "go.mod"}, {Step: BoxSCA, RuleID: "GHSA-2", Path: "requirements.txt"}})
	if dropped != 2 {
		t.Fatalf("dropped %d, want 2", dropped)
	}
	d = decodeUnscannedSarif(t, left)
	if len(d.Runs) != 1 || len(d.Runs[0].Invocations) != 1 || d.Runs[0].Tool.Driver.Name != "opengrep" {
		t.Fatalf("what is left: %+v", d.Runs)
	}
}
