//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessclose"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/sarifimport"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestSecurityAssessImportKeepsItsWordsAndItsRun (F6): one import of an
// assessment run, then one import of a later run that sees the same finding
// again, through the real import seam and the real findings store. The
// Findings tab lists one row titled in Observer's own words (not the generic
// "Imported from ... SARIF" line), the drawer says which assessment found it
// (the newest run that saw it again) and links to that finding in the run, and
// "See these findings" on either run opens exactly that run's findings.
func TestSecurityAssessImportKeepsItsWordsAndItsRun(t *testing.T) {
	h, first := modelHarness(t, true)
	st := store.New(h.s.db())
	own := func(ctx context.Context, root, tool string, data []byte, ownWords bool) (any, error) {
		hash := secposture.ProjectRootHash(root)
		res, err := sarifimport.Import(sarifimport.Input{
			Data: data, Tool: tool, ProjectRoot: root, ProjectRootHash: hash, Context: secassessclose.FileContext(root), OwnWords: ownWords,
		})
		if err != nil {
			return nil, errors.Join(dashapi.ErrSARIFImportInput, err)
		}
		if _, err := st.ReuseSecFindingKeys(ctx, hash, res.Findings); err != nil {
			return nil, err
		}
		created, err := secsvc.RecordRun(ctx, st, secscan.Target{ProjectRoot: root, Scope: policy.FindingScopeManual}, res, time.Now(), 0, secsvc.Gone{}, nil)
		return map[string]any{"findings": len(res.Findings), "new": created}, err
	}
	h.s.opts.SARIFImport = &dashapi.SARIFImport{
		Tools: []dashapi.SARIFImportTool{{ID: "other", Label: "Another tool"}}, MaxBytes: 1 << 20,
		Import:    func(ctx context.Context, r, tool string, d []byte) (any, error) { return own(ctx, r, tool, d, false) },
		ImportOwn: func(ctx context.Context, r, tool string, d []byte) (any, error) { return own(ctx, r, tool, d, true) },
	}
	h.s.opts.SecuritySelected = sarifRule("security.code", "security.scan.sarif-import")
	h.s.comps.svc = sarifSnapSvc{snap: componentstate.Snapshot{Configured: true}}

	checkAndImport := func(id string) {
		t.Helper()
		writeModelTestFile(t, h.root, secassess.ResultPaths(id).Model, strings.ReplaceAll(modelTestThreatModel, modelTestRun, id))
		if w := h.validate(id, false, true); w.Code != http.StatusOK {
			t.Fatalf("validate %s: %d %s", id, w.Code, w.Body)
		}
		if w, row := h.importRun(id); w.Code != http.StatusOK || row.State != "imported" {
			t.Fatalf("import %s: %d %s", id, w.Code, w.Body)
		}
	}
	list := func(query string) []securityFindingJS {
		t.Helper()
		w := httptest.NewRecorder()
		h.s.handleSecurityFindings(w, httptest.NewRequest(http.MethodGet, "/api/security/findings?project="+h.hash+query, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("list %s: %d %s", query, w.Code, w.Body)
		}
		var p securityFindingsPage
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p.Findings
	}
	drawer := func(id string) securityFindingDetail {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/api/security/findings/{id}", h.s.handleSecurityFinding)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/security/findings/"+id, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("detail: %d %s", w.Code, w.Body)
		}
		var d securityFindingDetail
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// The first run: one row, in Observer's own words, found by that run.
	checkAndImport(first)
	rows := list("")
	if len(rows) != 1 {
		t.Fatalf("after one import: %d rows", len(rows))
	}
	const title = "Spoofing, a missing mitigation at cmd/api/main.go:12"
	if rows[0].Message != title {
		t.Errorf("title = %q, want %q", rows[0].Message, title)
	}
	d := drawer(rows[0].ID)
	if d.RulePack != secfinding.AssessmentPack || d.Assessment == nil || d.Assessment.Run != first || d.Assessment.Kind != "threat_model" || d.Assessment.Item == "" || d.Assessment.KindTitle == "" {
		t.Fatalf("drawer = pack %q, assessment %+v", d.RulePack, d.Assessment)
	}

	// A later run sees the same finding again: still one row, the same title,
	// now found by the newest run; each run's own link lists the row.
	second := "fedcba9876543210"
	run, _ := h.runs.Get(first)
	run.ID, run.Import = second, nil
	if _, err := h.runs.Record(run, time.Now()); err != nil {
		t.Fatal(err)
	}
	checkAndImport(second)
	rows = list("")
	if len(rows) != 1 || rows[0].Message != title {
		t.Fatalf("after the re-import: %d rows, %+v", len(rows), rows)
	}
	if d := drawer(rows[0].ID); d.Assessment == nil || d.Assessment.Run != second {
		t.Fatalf("the newest run is not named: %+v", d.Assessment)
	}
	for _, id := range []string{first, second} {
		if got := list("&q=" + id); len(got) != 1 || got[0].ID != rows[0].ID {
			t.Errorf("run %s lists %d rows, want the one the run found", id, len(got))
		}
	}
	// An id that is not a run keeps the text search it always had: no row holds it.
	if got := list("&q=0000000000000000"); len(got) != 0 {
		t.Errorf("an unknown run id listed %d rows", len(got))
	}
}
