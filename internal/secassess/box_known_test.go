package secassess

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func knownSteps() []BoxStepResult {
	return []BoxStepResult{
		{Step: BoxSAST, Status: BoxStatusFound, Engine: "Opengrep", Findings: []BoxFinding{{RuleID: "python.eval", Path: "app.py", Line: 2, Level: "error", Message: "m"}}},
		{Step: BoxSCA, Status: BoxStatusFound, Engine: "osv-scanner", Findings: []BoxFinding{
			{RuleID: "GHSA-1", Path: "requirements.txt", Level: "error", Message: "m"},
			{RuleID: "GHSA-2", Path: "requirements.txt", Level: "warning", Message: "m"},
			{RuleID: "GHSA-1", Path: "go.mod", Level: "error", Message: "m"},
		}},
		{Step: BoxIaC, Status: BoxStatusFound, Engine: "Trivy", Findings: []BoxFinding{
			{RuleID: "DS-0002", Path: "Dockerfile", Line: 3, Level: "error", Message: "m"},
			{RuleID: "DS-0002", Path: "deploy/Dockerfile", Line: 1, Level: "error", Message: "m"},
		}},
	}
}

func countResults(t *testing.T, b []byte) map[string]int {
	t.Helper()
	var log boxSarifLog
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range log.Runs {
		out[r.Tool.Driver.Name] += len(r.Results)
	}
	return out
}

// A dependency is the same finding when the advisory and the file are the same; an
// infrastructure finding also on the line. Code-rule findings are never touched.
func TestBoxDropKnownDropsOnlyWhatALocalScanAlreadyHolds(t *testing.T) {
	sarif, n, _ := BoxSARIF(knownSteps(), nil)
	if n != 6 {
		t.Fatalf("%d results written", n)
	}
	known := []BoxKnown{
		{Step: BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"},
		{Step: BoxSCA, RuleID: "GHSA-2", Path: "go.mod"},                      // another file: not the same finding
		{Step: BoxIaC, RuleID: "DS-0002", Path: "Dockerfile", Line: 3},        // the same line
		{Step: BoxIaC, RuleID: "DS-0002", Path: "deploy/Dockerfile", Line: 9}, // another line: not the same finding
		{Step: BoxSAST, RuleID: "python.eval", Path: "app.py", Line: 2},       // never compared
	}
	out, dropped := BoxDropKnown(sarif, known)
	if dropped != 2 {
		t.Fatalf("dropped %d, want 2", dropped)
	}
	got := countResults(t, out)
	if got["Opengrep"] != 1 || got["osv-scanner"] != 2 || got["Trivy"] != 1 {
		t.Errorf("left %v", got)
	}
	var log boxSarifLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, r := range log.Runs {
		for _, res := range r.Results {
			left = append(left, r.Tool.Driver.Name+" "+res.RuleID+" "+res.Locations[0].Physical.Artifact.URI)
		}
	}
	want := "Opengrep python.eval app.py,osv-scanner GHSA-1 go.mod,osv-scanner GHSA-2 requirements.txt,Trivy DS-0002 deploy/Dockerfile"
	sort.Strings(left)
	wantSorted := strings.Split(want, ",")
	sort.Strings(wantSorted)
	if strings.Join(left, ",") != strings.Join(wantSorted, ",") {
		t.Errorf("left %v, want %v", left, wantSorted)
	}
}

func TestBoxDropKnownEdges(t *testing.T) {
	sarif, _, _ := BoxSARIF(knownSteps(), nil)
	if out, n := BoxDropKnown(sarif, nil); n != 0 || string(out) != string(sarif) {
		t.Errorf("nothing known: %d", n)
	}
	if out, n := BoxDropKnown(sarif, []BoxKnown{{Step: BoxSCA, RuleID: "GHSA-9", Path: "none.txt"}}); n != 0 || string(out) != string(sarif) {
		t.Errorf("no match must return the file as it was: %d", n)
	}
	if out, n := BoxDropKnown([]byte("not json"), []BoxKnown{{Step: BoxSCA, RuleID: "a", Path: "b"}}); n != 0 || string(out) != "not json" {
		t.Errorf("a file in another shape is left alone: %d", n)
	}
	// Everything held: nothing is left to import.
	only, _, _ := BoxSARIF([]BoxStepResult{{Step: BoxSCA, Status: BoxStatusFound, Engine: "osv-scanner", Findings: []BoxFinding{{RuleID: "GHSA-1", Path: "go.mod", Message: "m"}}}}, nil)
	if out, n := BoxDropKnown(only, []BoxKnown{{Step: BoxSCA, RuleID: "GHSA-1", Path: "go.mod"}}); n != 1 || out != nil {
		t.Errorf("all known: %d %q", n, out)
	}
	// A known finding of the wrong step never matches: the key carries the step.
	if _, n := BoxDropKnown(only, []BoxKnown{{Step: BoxIaC, RuleID: "GHSA-1", Path: "go.mod", Line: 1}}); n != 0 {
		t.Errorf("an infrastructure finding matched a dependency: %d", n)
	}
}
