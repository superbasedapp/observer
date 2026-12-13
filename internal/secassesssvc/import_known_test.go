package secassesssvc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// A box run's dependency and infrastructure findings that a scan on this machine already
// holds are left out of the import and counted; the rest are imported; a run whose every
// scanner finding is held is an import that added nothing, not a failure. Other kinds
// never drop anything.
func TestRunImportLeavesOutWhatALocalScanAlreadyHolds(t *testing.T) {
	now := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	steps := []secassess.BoxStepResult{
		{Step: secassess.BoxSAST, Status: secassess.BoxStatusFound, Engine: "Opengrep", Findings: []secassess.BoxFinding{{RuleID: "python.eval", Path: "app.py", Line: 2, Level: "error", Message: "m"}}},
		{Step: secassess.BoxSCA, Status: secassess.BoxStatusFound, Engine: "osv-scanner", Findings: []secassess.BoxFinding{
			{RuleID: "GHSA-1", Path: "requirements.txt", Level: "error", Message: "m"},
			{RuleID: "GHSA-2", Path: "go.mod", Level: "error", Message: "m"},
		}},
	}
	sarif, _, _ := secassess.BoxSARIF(steps, nil)
	var got []byte
	seam := func(_ context.Context, _ string, data []byte) (Counts, error) {
		got = data
		return Counts{Findings: strings.Count(string(data), `"ruleId"`), New: 1}, nil
	}
	run := Run{ID: rid, Kind: string(secassess.BoxAssessment)}
	run1 := func(t *testing.T, sarif []byte, known []secassess.BoxKnown, r Run) ImportRecord {
		t.Helper()
		root := t.TempDir()
		writeResult(t, root, "findings.sarif", string(sarif))
		got = nil
		rec, err := RunImport(context.Background(), ImportInput{ProjectRoot: root, Run: r, Selected: true, Seam: seam, SeamUncapped: seam, Now: now, Known: known})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}

	rec := run1(t, sarif, []secassess.BoxKnown{{Step: secassess.BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"}}, run)
	if rec.Outcome != "imported" || rec.Known != 1 || rec.Findings != 2 || strings.Contains(string(got), "GHSA-1") || !strings.Contains(string(got), "GHSA-2") {
		t.Fatalf("one held: %+v\n%s", rec, got)
	}

	rec = run1(t, sarif, []secassess.BoxKnown{
		{Step: secassess.BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"}, {Step: secassess.BoxSCA, RuleID: "GHSA-2", Path: "go.mod"},
	}, run)
	if rec.Outcome != "imported" || rec.Known != 2 || rec.Findings != 1 || strings.Contains(string(got), "GHSA") || !strings.Contains(string(got), "python.eval") {
		t.Fatalf("both dependencies held: %+v\n%s", rec, got)
	}

	// Only scanner findings, all held: nothing reaches the import, and it is still an import.
	only, _, _ := secassess.BoxSARIF(steps[1:], nil)
	rec = run1(t, only, []secassess.BoxKnown{
		{Step: secassess.BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"}, {Step: secassess.BoxSCA, RuleID: "GHSA-2", Path: "go.mod"},
	}, run)
	if rec.Outcome != "imported" || rec.Known != 2 || rec.Findings != 0 || rec.New != 0 || got != nil || rec.Reason != "" {
		t.Fatalf("all held: %+v seam got %s", rec, got)
	}

	// Nothing held: the file goes through as it was, the count is zero.
	rec = run1(t, sarif, nil, run)
	if rec.Outcome != "imported" || rec.Known != 0 || !strings.Contains(string(got), "GHSA-1") {
		t.Fatalf("none held: %+v", rec)
	}

	// Another kind's file is never compared.
	rec = run1(t, sarif, []secassess.BoxKnown{{Step: secassess.BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"}}, Run{ID: rid, Kind: "pentest_local"})
	if rec.Known != 0 || !strings.Contains(string(got), "GHSA-1") {
		t.Fatalf("another kind: %+v", rec)
	}
}
