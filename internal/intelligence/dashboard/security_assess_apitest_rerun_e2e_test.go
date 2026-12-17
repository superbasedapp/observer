//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The close from a newer test, end to end (security assessments, F7). An API
// access test's finding cannot be replayed (Observer sent its requests itself),
// so a newer test of the same file and address closes it, by the same rule table
// and to the same status as a replay: a person's click, not_reproduced, never
// fixed. This runs the whole flow through the real routes and the real findings
// store, against the fixture app (testdata/secassess/apitest/server.py):
//
//   - a first run finds the open report (a call that needs a login and answers
//     without one); its findings are imported;
//   - the app is fixed: the fixture is stopped and started again from a patched
//     copy of its script that asks for a login, on the same address;
//   - a second run of the same file and address reads the call as clear, and the
//     first run's finding can be closed from it (a process an agent started is
//     refused, a person's click closes it, a second click finds it closed);
//   - the app is broken again (the original script), a third run finds it, its
//     findings are imported, and the row opens again and says it came back after
//     a newer test closed it;
//   - the app is fixed once more, a fourth run closes it again (the second run no
//     longer counts: it ended before the finding came back), and a person opens
//     it again; with no run after that, there is nothing to close it from.
//
// It is opt-in, like the API access test's own check: it needs python3.
//
//	OBSERVER_SECASSESS_API_E2E=1 go test ./internal/intelligence/dashboard \
//	    -run TestSecurityAssessAPITestRerunE2E -v -count=1
const (
	rerunE2EOp     = "GET /api/v1/reports/summary"
	rerunE2EClose  = "/api/security/assessments/close"
	rerunE2EReopen = "/api/security/assessments/reopen"
)

// rerunE2EFix is the report route of the fixture and the same route asking for a
// login: the patched copy is the fixture with this one change.
const (
	rerunE2EFlaw = "        if path == \"/api/v1/reports/summary\" and method == \"GET\":\n            return self.send(200,"
	rerunE2EFixd = "        if path == \"/api/v1/reports/summary\" and method == \"GET\":\n            if user is None:\n                return self.send(401, {\"error\": \"login required\"})\n            return self.send(200,"
)

func TestSecurityAssessAPITestRerunE2E(t *testing.T) {
	if os.Getenv(apiE2EEnv) != "1" {
		t.Skip("set " + apiE2EEnv + "=1 to run the API access test end-to-end check (needs python3)")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	e := newAPIE2E(t)
	e.saveAccounts()
	e.h.s.opts.MayConfirm = secCloseMayConfirm
	wireAssessImport(e.h, store.New(e.h.s.db()))
	e.rerunFlow()
}

// patchedFixture writes a copy of the fixture script whose report route asks for
// a login, and returns its path.
func (e *apiE2E) patchedFixture() string {
	t := e.t
	t.Helper()
	src, err := os.ReadFile(filepath.Join(e.repoDir, "server.py"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(src), rerunE2EFlaw) != 1 {
		t.Fatal("the fixture's report route is not the text this check patches")
	}
	dst := filepath.Join(t.TempDir(), "server.py")
	if err := os.WriteFile(dst, []byte(strings.Replace(string(src), rerunE2EFlaw, rerunE2EFixd, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

// restart stops the fixture app and starts a script on the same address.
func (e *apiE2E) restart(script string) {
	e.t.Helper()
	e.stopFixture()
	e.startFixture(script)
}

// foundResult is the result of the report route's login check, which must be a
// finding.
func (e *apiE2E) foundResult(res apitestResultsJS, want string) secassessapi.Result {
	t := e.t
	t.Helper()
	for _, r := range res.Results {
		if r.Op == rerunE2EOp && r.Check == secassessapi.CheckNoLogin {
			if r.State != want {
				t.Fatalf("%s %s read %s (%s), want %s", r.Op, r.Check, r.State, r.Words, want)
			}
			return r
		}
	}
	t.Fatalf("no result for %s", rerunE2EOp)
	return secassessapi.Result{}
}

// closeState reads one finding's close state out of the model answer of a run, the
// way the page does.
func (e *apiE2E) closeState(run, finding string) securityAssessCloseJS {
	e.t.Helper()
	for _, s := range e.model(run).Closes {
		if s.Finding == finding {
			return s
		}
	}
	e.t.Fatalf("the model answer of %s has no close state for %s", run, finding)
	return securityAssessCloseJS{}
}

// post sends a POST through the whole mux as the named caller.
func (e *apiE2E) post(caller, path string, body map[string]any) (int, map[string]any) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	e.hold.caller = caller
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, strings.NewReader(string(raw))))
	rec := httptest.NewRecorder()
	e.hold.handler.ServeHTTP(rec, req)
	e.seen = append(e.seen, rec.Body.String())
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

type rerunRow struct{ ID, Status, Rule string }

// rows reads every finding row of the project straight from the table.
func (e *apiE2E) rows() []rerunRow {
	t := e.t
	t.Helper()
	rs, err := e.h.s.db().QueryContext(context.Background(), `SELECT id, status, rule_id FROM sec_findings WHERE project_root_hash = ? ORDER BY id`, e.h.hash)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	var out []rerunRow
	for rs.Next() {
		var r rerunRow
		if err := rs.Scan(&r.ID, &r.Status, &r.Rule); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// reportRow is the report route's finding row, the only one of its rule; it
// checks that the table holds rowsBefore rows (no second row), when that is >= 0.
func (e *apiE2E) reportRow(rowsBefore int) rerunRow {
	t := e.t
	t.Helper()
	rows := e.rows()
	if rowsBefore >= 0 && len(rows) != rowsBefore {
		t.Fatalf("the findings table holds %d rows, want %d: %+v", len(rows), rowsBefore, rows)
	}
	for _, r := range rows {
		if strings.Contains(r.Rule, "cwe-306") {
			return r
		}
	}
	t.Fatalf("no row for the report route's finding: %+v", rows)
	return rerunRow{}
}

func (e *apiE2E) importOf(run string) {
	t := e.t
	t.Helper()
	w, row := e.h.importRun(run)
	if w.Code != http.StatusOK || row.Import == nil || row.Import.Outcome != string(secassess.ImportDone) {
		t.Fatalf("import of %s: %d %s", run, w.Code, w.Body)
	}
}

func (e *apiE2E) rerunFlow() {
	t := e.t
	original := filepath.Join(e.repoDir, "server.py")
	patched := e.patchedFixture()
	no := func(s securityAssessCloseJS, what string) {
		t.Helper()
		if s.Offered || s.Words == "" || s.Replay != "" || s.Basis != string(secassess.CloseBasisRerun) {
			t.Fatalf("%s: the close state reads %+v, want a refusal with words and no replay on the newer-test basis", what, s)
		}
	}

	t.Log("== 1. the first run finds the open report; nothing to close it from yet ==")
	run1, res1, _ := e.start("openapi.yaml", e.base, false)
	f1 := e.foundResult(res1, secassessapi.StateFound).Finding
	if f1 == "" {
		t.Fatal("the found result names no finding")
	}
	s := e.closeState(run1, f1)
	no(s, "before the import")
	if s.Code != secassess.CloseNotTracked {
		t.Fatalf("before the import the code is %q, want %s", s.Code, secassess.CloseNotTracked)
	}
	e.importOf(run1)
	row := e.reportRow(-1)
	nRows := len(e.rows())
	if row.Status != "open" {
		t.Fatalf("the imported row is %q, want open", row.Status)
	}
	s = e.closeState(run1, f1)
	no(s, "after the import")
	if s.Code != secassess.CloseRerunNoNewer || s.Status != "open" {
		t.Fatalf("after the import: code %q status %q, want %s and open", s.Code, s.Status, secassess.CloseRerunNoNewer)
	}
	t.Logf("run %s found %s on the report route (finding %s); its row is open and says: %s", run1, secassessapi.CheckNoLogin, f1, s.Words)
	// A close asked for now is refused with the same code, and moves nothing.
	if code, out := e.post(dashapi.InitiatorHumanDashboard, rerunE2EClose, map[string]any{"run": run1, "finding": f1}); code != http.StatusConflict || out["code"] != secassess.CloseRerunNoNewer {
		t.Fatalf("a close with no newer test: %d %v, want 409 %s", code, out, secassess.CloseRerunNoNewer)
	}

	t.Log("== 2. the app is fixed, the test is run again, and the close is offered ==")
	e.restart(patched)
	run2, res2, _ := e.start("openapi.yaml", e.base, false)
	e.foundResult(res2, secassessapi.StateClear)
	s = e.closeState(run1, f1)
	if !s.Offered || s.Newer != run2 || s.Basis != string(secassess.CloseBasisRerun) || s.Replay != "" || s.Code != "" {
		t.Fatalf("after the newer test: %+v, want the close offered from run %s", s, run2)
	}
	if code, out := e.post(dashapi.InitiatorAgent, rerunE2EClose, map[string]any{"run": run1, "finding": f1}); code != http.StatusForbidden || out["code"] != codeCloseAgent {
		t.Fatalf("a close from an agent's process: %d %v, want 403 %s", code, out, codeCloseAgent)
	}
	if got := e.reportRow(nRows); got.Status != "open" {
		t.Fatalf("an agent's close moved the row: %+v", got)
	}
	code, out := e.post(dashapi.InitiatorHumanDashboard, rerunE2EClose, map[string]any{"run": run1, "finding": f1})
	if code != http.StatusOK {
		t.Fatalf("a person's close: %d %v", code, out)
	}
	if got := e.reportRow(nRows); got.Status != "not_reproduced" {
		t.Fatalf("the row after the close is %q, want not_reproduced (never fixed_verified)", got.Status)
	}
	s = e.closeState(run1, f1)
	if s.Closed == nil || s.Closed.Newer != run2 || s.Closed.Run != run1 || s.Closed.By != store.SecSenderPerson || s.Status != "not_reproduced" || s.Code != "" {
		t.Fatalf("the close state after the close: %+v closed=%+v", s, s.Closed)
	}
	low := strings.ToLower(s.Notice)
	if !strings.Contains(s.Notice, "newer test") || strings.Contains(low, "fixed") || strings.Contains(low, "verified") || strings.Contains(low, "confirmed") {
		t.Fatalf("the notice reads %q", s.Notice)
	}
	t.Logf("closed from run %s: %s", run2, s.Notice)
	if code, out := e.post(dashapi.InitiatorHumanDashboard, rerunE2EClose, map[string]any{"run": run1, "finding": f1}); code != http.StatusConflict || out["code"] != secassess.CloseNotOpen {
		t.Fatalf("a second close: %d %v, want 409 %s", code, out, secassess.CloseNotOpen)
	}

	t.Log("== 3. the app breaks again; a later run finds it, its import opens the row, and it says it came back ==")
	e.restart(original)
	run3, res3, _ := e.start("openapi.yaml", e.base, false)
	f3 := e.foundResult(res3, secassessapi.StateFound).Finding
	if got := e.reportRow(nRows); got.Status != "not_reproduced" {
		t.Fatalf("a run that is not imported moved the row: %+v", got)
	}
	e.importOf(run3)
	if got := e.reportRow(nRows); got.Status != "open" {
		t.Fatalf("the row after the later import is %q, want open (and no second row)", got.Status)
	}
	s = e.closeState(run1, f1)
	if s.CameBack == nil || s.CameBack.Newer != run2 || !strings.Contains(s.Notice, "Came back after a newer test closed it") || s.Closed != nil {
		t.Fatalf("after it came back: %+v came_back=%+v", s, s.CameBack)
	}
	// Run 2 ended before the finding came back, so it no longer counts.
	no(s, "after it came back")
	if s.Code != secassess.CloseRerunNoNewer {
		t.Fatalf("after it came back: code %q, want %s (run 2 ended before the finding was seen again)", s.Code, secassess.CloseRerunNoNewer)
	}
	if s3 := e.closeState(run3, f3); s3.CameBack == nil || s3.Code != secassess.CloseRerunNoNewer {
		t.Fatalf("the later run's own view: %+v", s3)
	}
	t.Logf("it came back: %s", s.Notice)

	t.Log("== 4. fixed once more: a run after the return closes it again, and a person can open it again ==")
	e.restart(patched)
	run4, res4, _ := e.start("openapi.yaml", e.base, false)
	e.foundResult(res4, secassessapi.StateClear)
	s = e.closeState(run1, f1)
	if !s.Offered || s.Newer != run4 {
		t.Fatalf("after the fourth run: %+v, want the close offered from run %s", s, run4)
	}
	if code, out := e.post(dashapi.InitiatorHumanDashboard, rerunE2EClose, map[string]any{"run": run1, "finding": f1}); code != http.StatusOK {
		t.Fatalf("the second close: %d %v", code, out)
	}
	if got := e.reportRow(nRows); got.Status != "not_reproduced" {
		t.Fatalf("the row after the second close is %q", got.Status)
	}
	code, out = e.post(dashapi.InitiatorHumanDashboard, rerunE2EReopen, map[string]any{"run": run1, "finding": f1})
	if code != http.StatusOK {
		t.Fatalf("a person's reopen: %d %v", code, out)
	}
	s = e.closeState(run1, f1)
	if s.Reopened == nil || s.Reopened.Newer != run4 || s.Status != "open" || !strings.Contains(s.Notice, "A newer test had closed it") {
		t.Fatalf("after the reopen: %+v reopened=%+v", s, s.Reopened)
	}
	// Reopening moved the line: run 4 ended before it, so a run after it is needed.
	no(s, "after the reopen")
	if s.Code != secassess.CloseRerunNoNewer {
		t.Fatalf("after the reopen: code %q, want %s", s.Code, secassess.CloseRerunNoNewer)
	}
	if code, out := e.post(dashapi.InitiatorHumanDashboard, rerunE2EReopen, map[string]any{"run": run1, "finding": f1}); code != http.StatusConflict {
		t.Fatalf("a reopen of an open row: %d %v, want 409", code, out)
	}
	// Nothing in any answer says the flaw is fixed.
	for _, b := range e.seen {
		if strings.Contains(b, `"status":"fixed_verified"`) {
			t.Fatal("an answer reports a fixed_verified status")
		}
	}
}
