//go:build !sbo_omit_security && !sbo_omit_security_scan_sarif_import && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_box_import_e2e_test.go holds the two box assessment end-to-end
// tests that take a run's own findings file in through the real SARIF importer
// (sarifImportDash over the machine's store, and importSARIFFile for the plain
// import). They live apart from security_assess_box_e2e_test.go because that
// importer is not in a build without security.scan.sarif-import
// (security_sarifimport_omit.go stands in for it), while the box assessment itself
// does not use it and its other tests run in that build.

// e2eImportView is the import part of a run's row the import route answers with.
type e2eImportView struct {
	Run struct {
		ID     string `json:"id"`
		Import *struct {
			Outcome     string         `json:"outcome"`
			Reason      string         `json:"reason"`
			Prepared    int            `json:"prepared"`
			PrepRefused map[string]int `json:"prep_refused"`
			Dropped     int            `json:"dropped"`
			Findings    int            `json:"findings"`
			New         int            `json:"new"`
			Refused     map[string]int `json:"refused"`
			Truncated   bool           `json:"truncated"`
		} `json:"import"`
	} `json:"run"`
}

// importRun takes in a run's own findings file the way the run view's button does.
func (e *boxE2E) importRun(runID string) e2eImportView {
	e.t.Helper()
	code, raw := e.call(http.MethodPost, "/api/security/assessments/import", map[string]string{"run": runID})
	if code != http.StatusOK {
		e.t.Fatalf("import = %d %s", code, raw)
	}
	var v e2eImportView
	if err := json.Unmarshal(raw, &v); err != nil || v.Run.Import == nil {
		e.t.Fatalf("import answer: %v (%s)", err, raw)
	}
	return v
}

// storedFindings counts the findings the store holds for the project.
func (e *boxE2E) storedFindings() int {
	e.t.Helper()
	var n int
	if err := e.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sec_findings WHERE project_root_hash = ?`, e.hash).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// TestBoxAssessmentE2EImportKeepsEveryFinding: a box run that found 1500 results
// (more than the 1000 any other import keeps) has every one of them in the findings
// file, taken in by the import route through the daemon's real SARIF import seam,
// and stored: 1500 findings, none left out, no truncation, and the run row counts
// what the import says. A second import of the same file adds nothing new.
func TestBoxAssessmentE2EImportKeepsEveryFinding(t *testing.T) {
	// big.py has 1100 flagged lines and app.py one; this file adds 399.
	var more strings.Builder
	for i := 0; i < 399; i++ {
		fmt.Fprintf(&more, "y%d = eval(request.args['b%d'])\n", i, i)
	}
	e := newBoxE2EWith(t, "box_enabled = true\n", nil, boxE2EOptions{ImportWired: true, ExtraFiles: map[string]string{"more.py": more.String()}})
	p := e.plan("")
	if code, raw := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if _, _, n := run.step(t, "sast"); n != 1500 || run.Box.Findings != 1500 {
		t.Fatalf("the scan kept %d, the run row says %d, want 1500", n, run.Box.Findings)
	}
	var sarif struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(e.runFolderFile(p.RunID, "sarif"), &sarif); err != nil || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 1500 {
		t.Fatalf("findings file: %v, %d runs", err, len(sarif.Runs))
	}
	if n := e.storedFindings(); n != 0 {
		t.Fatalf("%d findings stored before the import", n)
	}

	v := e.importRun(p.RunID)
	imp := v.Run.Import
	if imp.Outcome != string(secassess.ImportDone) || imp.Prepared != 1500 || imp.Findings != 1500 || imp.New != 1500 {
		t.Fatalf("import = %+v, want 1500 prepared, 1500 findings, 1500 new", imp)
	}
	if imp.Truncated || imp.Dropped != 0 || len(imp.PrepRefused) != 0 || len(imp.Refused) != 0 {
		t.Fatalf("import left something out: %+v", imp)
	}
	if n := e.storedFindings(); n != 1500 {
		t.Fatalf("the store holds %d findings, want 1500", n)
	}
	// Taken in again, the same file adds no new finding.
	again := e.importRun(p.RunID).Run.Import
	if again.Findings != 1500 || again.New != 0 {
		t.Errorf("a second import = %+v, want 1500 findings and none new", again)
	}
	if n := e.storedFindings(); n != 1500 {
		t.Errorf("the store holds %d findings after a second import, want 1500", n)
	}
}

// TestBoxAssessmentE2EPlainImportOfTheSameFileStillKeepsAThousand: the file the box
// wrote, taken in through the plain import (the CLI verb and the dashboard's upload
// route, and the seam every other kind uses), keeps at most 1000 results as it
// always did. Only the box kind's own import lifts the limit.
func TestBoxAssessmentE2EPlainImportOfTheSameFileStillKeepsAThousand(t *testing.T) {
	var more strings.Builder
	for i := 0; i < 399; i++ {
		fmt.Fprintf(&more, "y%d = eval(request.args['b%d'])\n", i, i)
	}
	e := newBoxE2EWith(t, "box_enabled = true\n", nil, boxE2EOptions{ImportWired: true, ExtraFiles: map[string]string{"more.py": more.String()}})
	p := e.plan("")
	if code, raw := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	e.waitEnded(p.RunID)
	// The file is the one the box wrote.
	data := e.runFolderFile(p.RunID, "sarif")
	rep, err := importSARIFFile(context.Background(), store.New(e.db), e.root, "other", data)
	if err != nil {
		t.Fatalf("the plain import: %v", err)
	}
	if rep.Findings != 1000 || !rep.Truncated {
		t.Fatalf("the plain import kept %d (truncated %v), want 1000 and truncated", rep.Findings, rep.Truncated)
	}
}
