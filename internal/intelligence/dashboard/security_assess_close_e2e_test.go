//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessclose"
	"github.com/marmutapp/superbased-observer/internal/secassessreplay"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secfinding/sarif"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/sarifimport"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The close and reopen end-to-end check (lane A6). It runs the whole flow a
// person goes through on a penetration-test finding, through the real routes
// and the real findings store, on the notes fixture (testdata/secassess) with
// the scripted stand-in agent (testdata/secassess/standin/agent.py, mode plain):
//
//   - a pen-test run is imported (the import seam here is the one cmd/observer
//     builds, over the same packages: sarifimport with the file reader of
//     secassessclose, the second-identity fallback, secsvc.RecordRun);
//   - the vulnerable code is edited in the workspace, which stands in for "Fix
//     with an agent" (the real launch is held for a person, as it is today);
//   - replays in a clean box (lane A2) show the attack failing and the control
//     working, and a person closes the finding from the latest replay;
//   - the flaw is put back with code inserted above it, a later run is
//     imported, and the closed row reopens (no second row) and says it came
//     back.
//
// The refusals are run on the way: nothing to close from, a request that hides
// a credential, an attack that still works, a control that fails, a replay
// record that was edited, a run whose audit was not clean, a finding with no
// row, a close from a process an AI agent started, a close without the confirm
// token.
//
// It is opt-in: it needs bubblewrap, python3 and a Go toolchain, and runs for
// a few minutes.
//
//	OBSERVER_SECASSESS_CLOSE_E2E=1 go test ./internal/intelligence/dashboard \
//	    -run TestSecurityAssessCloseE2E -v -count=1
//
// OBSERVER_SECASSESS_REPLAY_EXE and OBSERVER_SECASSESS_REPLAY_BWRAP work as
// they do for the replay check.
const closeE2EEnv = "OBSERVER_SECASSESS_CLOSE_E2E"

const closeE2EPath = "/api/security/assessments/close"

// closeE2EFlaw is the vulnerable line of the fixture's note search and its
// parameterized replacement; closeE2EBroken makes the whole route refuse, the
// kind of "fix" that breaks the app.
const (
	closeE2EFlawA = `    sql = f"SELECT id, title, owner_id FROM notes WHERE is_public = 1 AND title LIKE '%{q}%'"` + "\n"
	closeE2EFlawB = `    h.json(200, db_all(sql))` + "\n"
	closeE2EFixA  = `    sql = "SELECT id, title, owner_id FROM notes WHERE is_public = 1 AND title LIKE ?"` + "\n"
	closeE2EFixB  = `    h.json(200, db_all(sql, ("%" + q + "%",)))` + "\n"
	// closeE2EBroken replaces the whole body of route_notes after its first line.
	closeE2EBroken = `    h.json(403, {"error": "search is switched off"})` + "\n    return\n"
	// closeE2EAbove is code added above route_notes: every line below it moves.
	closeE2EAbove = "def note_total():\n    rows = db_all(\"SELECT id FROM notes\")\n    return len(rows)\n\n\ndef note_owner_total(owner):\n    return len(db_all(\"SELECT id FROM notes WHERE owner_id = ?\", (owner,)))\n\n\n"
)

func TestSecurityAssessCloseE2E(t *testing.T) {
	if os.Getenv(closeE2EEnv) != "1" {
		t.Skip("set " + closeE2EEnv + "=1 to run the close and reopen end-to-end check (needs bubblewrap, python3 and a Go toolchain)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("replay boxes are Linux and WSL2 only")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	bwraps := replayE2EBwraps()
	if len(bwraps) == 0 {
		t.Skip("no working bubblewrap with a private network namespace on this machine")
	}
	t.Setenv(keystore.EnvTestKeystore, keystore.TestKeystoreMemory)
	exe := replayE2EObserver(t)
	bw := bwraps[0]

	stubTools(t, secassess.ToolFacts{"python3": true, "curl": true})
	h := newRelaxHarness(t, "")
	replayE2EProject(t, h.root)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	boxTemp := t.TempDir()
	boxer := secassessreplay.New(secassessreplay.Config{SelfExe: exe, Bwrap: bw.path, TempDir: boxTemp})
	h.s.opts.Replay = boxer.Seam(ctx)

	e := &replayE2E{
		t: t, h: h, bw: bw, boxTemp: boxTemp,
		agentPy: filepath.Join(replayE2ERepoRoot(t), "testdata", "secassess", "standin", "agent.py"),
		side:    secassesssvc.Shared(secassesssvc.Path(h.s.opts.DBPath)).Side(),
	}
	t.Cleanup(e.stopAll)
	c := &closeE2E{replayE2E: e, st: store.New(h.s.db())}
	c.wireImport()
	t.Logf("bubblewrap %s at %s", bw.version, bw.path)
	c.flow()
}

// closeE2E is the check's machinery on top of the replay check's.
type closeE2E struct {
	*replayE2E
	st *store.Store
	// hold is the hold harness: the mux handler and the caller it reports.
	hold *llmrtHold
}

// wireImport gives the harness the import seam cmd/observer builds
// (importSARIFFileWith), over the same packages. package main cannot be
// imported from here, so the few lines are written out again; the real
// function has its own test in cmd/observer.
func (c *closeE2E) wireImport() { wireAssessImport(c.h, c.st) }

// wireAssessImport is that seam for any harness and findings store: the API
// access test's check reuses it to import a run's findings the way the page does.
func wireAssessImport(h *relaxHarness, st *store.Store) {
	h.s.opts.SARIFImport = &dashapi.SARIFImport{
		Tools: []dashapi.SARIFImportTool{{ID: "other", Label: "Another tool"}}, MaxBytes: sarif.MaxBytes,
		Import: func(ctx context.Context, root, tool string, data []byte) (any, error) {
			hash := secposture.ProjectRootHash(root)
			res, err := sarifimport.Import(sarifimport.Input{
				Data: data, Tool: tool, ProjectRoot: root, ProjectRootHash: hash, Context: secassessclose.FileContext(root),
			})
			if err != nil {
				return nil, errors.Join(dashapi.ErrSARIFImportInput, err)
			}
			if _, err := st.ReuseSecFindingKeys(ctx, hash, res.Findings); err != nil {
				return nil, err
			}
			created, err := secsvc.RecordRun(ctx, st, secscan.Target{ProjectRoot: root, Scope: policy.FindingScopeManual}, res, time.Now(), 0, secsvc.Gone{}, nil)
			return map[string]any{"findings": len(res.Findings), "new": created}, err
		},
	}
	h.s.opts.SecuritySelected = sarifRule("security.code", "security.scan.sarif-import")
	h.s.comps.svc = sarifSnapSvc{snap: componentstate.Snapshot{Configured: true}}
}

// ---- reading the findings store directly ----

type closeRow struct {
	ID, Key, Rule, Rel, Status, Context, ClosedAt string
	Line                                          int
}

// rows reads every finding row of the project straight from the table.
func (c *closeE2E) rows() []closeRow {
	t := c.t
	t.Helper()
	rs, err := c.h.s.db().QueryContext(context.Background(), `SELECT id, local_key, rule_id, rel_path, start_line, status, context_key, closed_at
		FROM sec_findings WHERE project_root_hash = ? ORDER BY start_line`, c.h.hash)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	var out []closeRow
	for rs.Next() {
		var r closeRow
		if err := rs.Scan(&r.ID, &r.Key, &r.Rule, &r.Rel, &r.Line, &r.Status, &r.Context, &r.ClosedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (c *closeE2E) rowByKey(key string) (closeRow, bool) {
	for _, r := range c.rows() {
		if r.Key == key {
			return r, true
		}
	}
	return closeRow{}, false
}

// tail is the last characters of an id, the part that tells rows apart.
func tail(id string) string {
	if len(id) <= 6 {
		return id
	}
	return id[len(id)-6:]
}

type closeEvent struct{ Kind, Detail string }

func (c *closeE2E) events(rowID string) []closeEvent {
	t := c.t
	t.Helper()
	rs, err := c.h.s.db().QueryContext(context.Background(), `SELECT kind, detail FROM sec_finding_events WHERE finding_id = ? ORDER BY id`, rowID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	var out []closeEvent
	for rs.Next() {
		var ev closeEvent
		if err := rs.Scan(&ev.Kind, &ev.Detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// places re-derives a run's findings with the settings its import ran under
// and returns where each result stands, read with the real derivation.
func (c *closeE2E) places(run string) map[string]secassessclose.Place {
	t := c.t
	t.Helper()
	r, ok := c.h.runs.Get(run)
	if !ok || r.Import == nil || r.Import.Derived == nil {
		t.Fatalf("run %s has no import record: %+v", run, r.Import)
	}
	rec, ok := secassesssvc.ReadModel(c.side, run)
	if !ok || rec.Result.PT == nil {
		t.Fatalf("run %s has no stored result", run)
	}
	k, _ := secassess.KindByID(r.Kind)
	d := secassess.DeriveSARIF(rec.Result, secassess.DeriveOptions{
		Tag: k.Tag, RunID: run, MinBand: secassess.Band(r.Import.Derived.MinBand), Cap: r.Import.Derived.Cap, Dedup: r.Import.Derived.Dedup, LLMEdition: r.LLMEdition(),
	})
	return secassessclose.PlacesBySource(c.h.hash, d.Results)
}

// ---- the routes ----

// asPerson makes the daemon's caller resolver say a person's dashboard sent
// the request (the origin human_dashboard, which is the only one a close or a
// reopen is served for) and returns the undo. The stub stands for the real
// resolver, which traces the connection to a process that is no agent's.
func (c *closeE2E) asPerson() (restore func()) {
	old := c.h.s.opts.LaunchCaller
	c.h.s.opts.LaunchCaller = func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return dashapi.InitiatorHumanDashboard, ""
	}
	return func() { c.h.s.opts.LaunchCaller = old }
}

// closeAs posts a close the way the dashboard does: JSON with the confirm
// token, from a person's dashboard.
func (c *closeE2E) closeAs(run, finding string, confirm bool) (int, map[string]any) {
	c.t.Helper()
	defer c.asPerson()()
	w := postAssess(c.t, c.h.s.handleSecurityAssessClose, closeE2EPath, map[string]any{"run": run, "finding": finding}, confirm)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// closeVia posts a close through the whole mux as the named caller (a person's
// dashboard, or a process an AI agent started).
func (c *closeE2E) closeVia(caller, run, finding string) (int, map[string]any) {
	c.t.Helper()
	raw, _ := json.Marshal(map[string]any{"run": run, "finding": finding})
	c.hold.caller = caller
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+closeE2EPath, strings.NewReader(string(raw))))
	rec := httptest.NewRecorder()
	c.hold.handler.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// reopenVia posts a reopen through the whole mux as the named caller.
func (c *closeE2E) reopenVia(caller, run, finding string) (int, map[string]any) {
	c.t.Helper()
	raw, _ := json.Marshal(map[string]any{"run": run, "finding": finding})
	c.hold.caller = caller
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/security/assessments/reopen", strings.NewReader(string(raw))))
	rec := httptest.NewRecorder()
	c.hold.handler.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// state reads one finding's close state out of the model answer, the way the
// page does.
func (c *closeE2E) state(run, finding string) securityAssessCloseJS {
	c.t.Helper()
	code, m := c.h.model(run)
	if code != http.StatusOK {
		c.t.Fatalf("model of %s: %d", run, code)
	}
	for _, s := range m.Closes {
		if s.Finding == finding {
			return s
		}
	}
	c.t.Fatalf("the model answer of %s has no close state for %s (%d states)", run, finding, len(m.Closes))
	return securityAssessCloseJS{}
}

// refused checks that a close of the finding is refused with the code, that the
// page shows the same code with a sentence and no button, and that no row moved.
func (c *closeE2E) refused(run, finding, code string) {
	t := c.t
	t.Helper()
	before := c.statuses()
	st := c.state(run, finding)
	if st.Offered || st.Code != code || st.Words == "" {
		t.Fatalf("%s of %s: the page shows offered=%v code=%q words=%q, want no button and code %q", finding, run, st.Offered, st.Code, st.Words, code)
	}
	status, body := c.closeAs(run, finding, true)
	if status != http.StatusConflict || body["code"] != code {
		t.Fatalf("close of %s: %d %v, want 409 %s", finding, status, body, code)
	}
	if after := c.statuses(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("a refused close moved a row: %v -> %v", before, after)
	}
	t.Logf("refused: %s %s -> %s: %s", run, finding, code, st.Words)
}

// statuses is each row's status, in line order, for a before and after.
func (c *closeE2E) statuses() []string {
	var out []string
	for _, r := range c.rows() {
		out = append(out, tail(r.ID)+":"+r.Status)
	}
	return out
}

// ---- the project's code ----

func (c *closeE2E) serverPy() string {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.h.root, "server.py"))
	if err != nil {
		c.t.Fatal(err)
	}
	return string(b)
}

// edit replaces text in the project's server.py and fails when it was not there:
// the scripted edit stands in for an agent's.
func (c *closeE2E) edit(from, to string) {
	c.t.Helper()
	src := c.serverPy()
	if strings.Count(src, from) != 1 {
		c.t.Fatalf("server.py does not hold exactly one %q", from)
	}
	if err := os.WriteFile(filepath.Join(c.h.root, "server.py"), []byte(strings.Replace(src, from, to, 1)), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

func (c *closeE2E) lineOf(needle string) int {
	for i, ln := range strings.Split(c.serverPy(), "\n") {
		if strings.Contains(ln, needle) {
			return i + 1
		}
	}
	c.t.Fatalf("server.py has no line with %q", needle)
	return 0
}

func (c *closeE2E) setAudit(run string, v secassess.AuditVerdict) {
	c.t.Helper()
	if _, _, err := c.h.runs.Mutate(run, func(x *secassesssvc.Run) error { x.Audit = string(v); return nil }); err != nil {
		c.t.Fatal(err)
	}
}

// words checks the sentences a close shows or writes carry none of the words
// this action may never use: the flaw is never called fixed, and nothing here
// says verified or confirmed.
func (c *closeE2E) words(what, s string) {
	c.t.Helper()
	low := strings.ToLower(s)
	for _, bad := range []string{"fixed", "verified", "confirmed", "—"} {
		if strings.Contains(low, bad) {
			c.t.Errorf("%s says %q: %q", what, bad, s)
		}
	}
}

// ---- the flow ----

func (c *closeE2E) flow() {
	t, h, e := c.t, c.h, c.replayE2E
	// The daemon's own rule for who may close or reopen: the held-launch confirm
	// rule (cmd/observer wires agentlaunch.MayConfirm the same way).
	h.s.opts.MayConfirm = secCloseMayConfirm
	flawLine := c.lineOf("title LIKE '%{q}%'")

	t.Log("== 1. a pen-test run, imported; the keys tie ==")
	a := e.pentest("plain", replayE2EStartEnv)
	ra, _ := h.runs.Get(a.id)
	t.Logf("the run's audit verdict as the harness leaves it: %q (the harness has no snapshot to audit, so the checks below set it)", ra.Audit)
	c.setAudit(a.id, secassess.AuditNoChange)

	// Before the import nothing is tracked, whatever the replay would say.
	c.refused(a.id, "PT-01", secassess.CloseNotTracked)

	w, row := h.importRun(a.id)
	if w.Code != http.StatusOK || row.State != "imported" || row.Import == nil || row.Import.Derived == nil {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	d := row.Import.Derived
	t.Logf("import: %d findings, %d new; derived: considered %d kept %d duplicate %d under band %d", row.Import.Findings, row.Import.New, d.Considered, d.Kept, d.Duplicate, d.UnderMinBand)
	placesA := c.places(a.id)
	rowsA := c.rows()
	if len(rowsA) != 3 || len(placesA) != 3 {
		t.Fatalf("%d rows and %d places after the import, want 3 and 3 (PT-01, PT-02, PT-04; PT-05 repeats PT-01's place): %+v", len(rowsA), len(placesA), rowsA)
	}
	if _, ok := placesA["PT-05"]; ok {
		t.Fatal("PT-05 repeats PT-01's place and must have no key of its own")
	}
	for _, id := range []string{"PT-01", "PT-02", "PT-04"} {
		p := placesA[id]
		r, ok := c.rowByKey(p.Key)
		if !ok {
			t.Fatalf("%s: LocalKeyFor gives %q and no row holds it: %+v", id, p.Key, rowsA)
		}
		if r.Rule != p.RuleID || r.Rel != p.Path || r.Line != p.Line || r.Status != "open" || r.Context == "" {
			t.Errorf("%s: row %+v does not match the place %+v (a context key must be stored too)", id, r, p)
		}
		t.Logf("%s: LocalKeyFor %s... is the key of row ...%s at %s:%d, context key %s...", id, p.Key[:12], tail(r.ID), r.Rel, r.Line, r.Context[:12])
	}
	if rowOf, _ := c.rowByKey(placesA["PT-01"].Key); rowOf.Line != flawLine {
		t.Fatalf("PT-01's row is at line %d, the flaw is at %d", rowOf.Line, flawLine)
	}
	pt1Row, _ := c.rowByKey(placesA["PT-01"].Key)
	pt1Key := pt1Row.Key

	t.Log("== 2. refusals that need no fix ==")
	c.refused(a.id, "PT-01", secassess.CloseNoReplay)
	c.refused(a.id, "PT-04", secassess.CloseHiddenCredential)
	c.refused(a.id, "PT-05", secassess.CloseNotTracked)
	// The request itself refuses a body with no confirm token.
	if status, _ := c.closeAs(a.id, "PT-01", false); status != http.StatusForbidden {
		t.Errorf("a close without the confirm token: %d, want 403", status)
	}

	// The attack still works: the code is as the run found it.
	v0 := e.replay(a.id, "PT-01")
	e.replayed(v0, true)
	c.refused(a.id, "PT-01", secassess.CloseAttackStillWorks)

	// A later test finds the flaw again after that replay (the run's findings are
	// imported once more, which the findings store sees as a later sighting while
	// the code is still as the run found it): the replay no longer stands for the
	// finding, whatever it showed. The row never closed, so nothing reopened.
	if w, _ := h.importRun(a.id); w.Code != http.StatusOK {
		t.Fatalf("the second import: %d %s", w.Code, w.Body)
	}
	if r, _ := c.rowByKey(pt1Key); r.Status != "open" {
		t.Fatalf("the row after a second sighting: %+v, want open", r)
	}
	stale := c.state(a.id, "PT-01")
	if stale.Offered || stale.Code != secassess.CloseReplayStale || !strings.Contains(stale.Words, "A later test found this again after the replay") {
		t.Fatalf("the close state after a later sighting: %+v, want %s with its words", stale, secassess.CloseReplayStale)
	}
	c.refused(a.id, "PT-01", secassess.CloseReplayStale)
	t.Logf("later sighting: replay %s now refused as %s: %s", v0.ID, stale.Code, stale.Words)

	// A hidden-credential finding stays refused after a replay was asked for.
	e.notReplayed(e.replay(a.id, "PT-04"), secassess.ReplayHiddenCredential, "")
	c.refused(a.id, "PT-04", secassess.CloseHiddenCredential)

	// A replay record edited by hand.
	v02 := e.replay(a.id, "PT-02")
	e.replayed(v02, true)
	e.tamper(a, v02)
	c.refused(a.id, "PT-02", secassess.CloseRecordTampered)

	t.Log("== 3. a fix that breaks the app: the control fails ==")
	c.edit(closeE2EFlawA+closeE2EFlawB, closeE2EBroken)
	vBroken := e.replay(a.id, "PT-01")
	if vBroken.State != secassess.ReplayStateReplayed || vBroken.Verdict == nil || vBroken.Verdict.AttackHeld || !vBroken.Verdict.AttackAnswered || vBroken.Verdict.ControlWorks {
		t.Fatalf("the broken route's replay: %+v verdict %+v", vBroken, vBroken.Verdict)
	}
	t.Logf("broken route: attack answered %d, control answered %d (the log has %d)", vBroken.Attack.Status, vBroken.Control.Status, 200)
	c.refused(a.id, "PT-01", secassess.CloseControlFails)

	t.Log("== 4. the fix; a retest (the replay) shows the attack failing and the control working ==")
	c.edit(closeE2EBroken, closeE2EFixA+closeE2EFixB)
	p := h.planFor("pentest_retest", h.retestQuery(a.id))
	t.Logf("the retest card's plan for this run as it is today: ok=%v code=%q reason=%q (the agent-run retest labels findings and imports nothing; the replay is what a close reads)", p.OK, p.Code, p.Reason)
	vFix := e.replay(a.id, "PT-01")
	e.replayed(vFix, false)
	if vFix.Verdict.AttackHeld || !vFix.Verdict.AttackAnswered || !vFix.Verdict.ControlWorks || vFix.Attack.Status >= 500 || vFix.Control.Status != http.StatusOK {
		t.Fatalf("the fix's replay: attack %d %q, control %d, verdict %+v", vFix.Attack.Status, vFix.Attack.BodyExcerpt, vFix.Control.Status, vFix.Verdict)
	}
	t.Logf("fixed code: attack answered %d %q (does not show the finding), control answered %d", vFix.Attack.Status, vFix.Attack.BodyExcerpt, vFix.Control.Status)

	// A boundary audit that was not clean, or not done, never reads as clean.
	for _, v := range []secassess.AuditVerdict{secassess.AuditChanged, secassess.AuditOff, secassess.AuditPartial} {
		c.setAudit(a.id, v)
		c.refused(a.id, "PT-01", secassess.CloseAuditNotClean)
	}
	c.setAudit(a.id, secassess.AuditNoChange)
	st := c.state(a.id, "PT-01")
	if !st.Offered || st.Replay != vFix.ID || st.ReplayAt != vFix.StartedAt || st.Status != "open" || st.Code != "" {
		t.Fatalf("the close state after a good replay: %+v, want offered on %s", st, vFix.ID)
	}
	t.Logf("offered: PT-01 on replay %s started %s", st.Replay, st.ReplayAt)

	t.Log("== 5. an AI agent cannot close; an unidentified sender and a person can ==")
	c.hold = newLLMRTHold(t, h)
	status, body := c.closeVia(dashapi.InitiatorAgent, a.id, "PT-01")
	if status != http.StatusForbidden || body["code"] != codeCloseAgent {
		t.Fatalf("a close from an agent's process: %d %v, want 403 %s", status, body, codeCloseAgent)
	}
	t.Logf("agent's close: %d %v", status, body)
	if r, _ := c.rowByKey(pt1Key); r.Status != "open" {
		t.Fatalf("an agent's close moved the row to %s", r.Status)
	}
	// A sender the daemon could not place (the owner's browser under WSL2 reaches
	// the daemon through a relay, so it often reads as unknown) is allowed, the
	// same as it is for confirming a held launch: it closes, and the closed event
	// and the finding both say the sender was not identified.
	status, body = c.closeVia(dashapi.InitiatorUnknown, a.id, "PT-01")
	if status != http.StatusOK {
		t.Fatalf("a close from an unidentified sender: %d %v, want 200", status, body)
	}
	closed, _ := body["close"].(map[string]any)
	t.Logf("unidentified sender's close: %d notice=%v", status, closed["notice"])
	r1, _ := c.rowByKey(pt1Key)
	if r1.Status != string(policy.FindingStatusNotReproduced) || r1.ClosedAt == "" {
		t.Fatalf("PT-01's row after the close: %+v", r1)
	}
	if r1.Status == "fixed_verified" {
		t.Fatal("a replay closed a finding as fixed_verified")
	}
	evs := c.events(r1.ID)
	wantDetail := store.SecClosedByReplayDetail(vFix.ID, a.id, vFix.StartedAt, store.SecSenderUnknown)
	if last := evs[len(evs)-1]; last.Kind != store.SecEventClosed || last.Detail != wantDetail || !strings.HasSuffix(last.Detail, " by unknown") {
		t.Fatalf("the last event of the row: %+v, want closed %q", last, wantDetail)
	}
	t.Logf("closed event: %q", wantDetail)
	for _, need := range []string{vFix.ID, a.id, vFix.StartedAt} {
		if !strings.Contains(wantDetail, need) {
			t.Errorf("the closed event does not name %q", need)
		}
	}
	after := c.state(a.id, "PT-01")
	if after.Closed == nil || after.Closed.Replay != vFix.ID || after.Closed.Run != a.id || after.Closed.ReplayAt != vFix.StartedAt || after.Status != "not_reproduced" || after.Offered {
		t.Fatalf("the page after the close: %+v", after)
	}
	c.words("the closed notice", after.Notice)
	if !strings.Contains(after.Notice, "from the dashboard; Observer could not tell which program sent it") || after.Closed.By != store.SecSenderUnknown {
		t.Fatalf("the closed notice does not say the sender was not identified: %+v", after)
	}
	t.Logf("page says: %s", after.Notice)
	// Two clicks close it once; the other findings did not move.
	if status, body := c.closeAs(a.id, "PT-01", true); status != http.StatusConflict || body["code"] != secassess.CloseNotOpen {
		t.Errorf("a second close: %d %v, want 409 %s", status, body, secassess.CloseNotOpen)
	}
	for _, id := range []string{"PT-02", "PT-04"} {
		if r, _ := c.rowByKey(placesA[id].Key); r.Status != "open" {
			t.Errorf("%s's row is %s after PT-01 was closed", id, r.Status)
		}
	}
	// The fix observation loop never promotes a replay's close to fixed_verified.
	if ok, err := c.st.MarkSecFindingFixedVerified(context.Background(), r1.ID, "observed test command", secfinding.FixObservations{TestCommandObserved: true}, time.Now()); err != nil || ok {
		t.Errorf("MarkSecFindingFixedVerified moved a row a replay closed (moved %v, err %v)", ok, err)
	}
	if r, _ := c.rowByKey(pt1Key); r.Status != "not_reproduced" {
		t.Errorf("the row is %s after the fix loop's mark", r.Status)
	}
	// The undo of a close (no dead ends): an agent cannot reopen, a person can
	// (the event says so), a second click has nothing to reopen, and the replay
	// that closed the row no longer stands for it. A new replay after the reopen
	// is what a person closes it on again, through the route, as a person.
	if code, body := c.reopenVia(dashapi.InitiatorAgent, a.id, "PT-01"); code != http.StatusForbidden || body["code"] != codeReopenAgent {
		t.Errorf("an agent's reopen: %d %v, want 403 %s", code, body, codeReopenAgent)
	}
	if r, _ := c.rowByKey(pt1Key); r.Status != "not_reproduced" {
		t.Errorf("an agent's refused reopen moved the row to %s", r.Status)
	}
	code, body := c.reopenVia(dashapi.InitiatorHumanDashboard, a.id, "PT-01")
	if code != http.StatusOK {
		t.Fatalf("a person's reopen: %d %v", code, body)
	}
	if r, _ := c.rowByKey(pt1Key); r.Status != "open" || r.ClosedAt != "" {
		t.Fatalf("the row after a person's reopen: %+v, want open", r)
	}
	evs = c.events(r1.ID)
	if last := evs[len(evs)-1]; last.Kind != store.SecEventReopened || last.Detail != "by human_dashboard" {
		t.Fatalf("the last event after a person's reopen: %+v, want reopened \"by human_dashboard\"", last)
	}
	t.Logf("person's reopen: %d, event %q", code, evs[len(evs)-1].Detail)
	st = c.state(a.id, "PT-01")
	if st.Status != "open" || st.Closed != nil || st.CameBack != nil || st.Code != secassess.CloseReplayStale || st.Reopened == nil || st.Reopened.By != store.SecSenderPerson {
		t.Errorf("the page after a person's reopen: %+v, want open, not closed, not came-back, reopened by a person, and the replay stale (%s)", st, secassess.CloseReplayStale)
	}
	c.words("the reopened notice", st.Notice)
	t.Logf("page says: %s", st.Notice)
	if code, body := c.reopenVia(dashapi.InitiatorHumanDashboard, a.id, "PT-01"); code != http.StatusConflict || body["code"] != codeReopenNotClosed {
		t.Errorf("a second reopen: %d %v, want 409 %s", code, body, codeReopenNotClosed)
	}
	// A replay that starts after the reopen is the one a close can rest on now;
	// this time the person's click closes it, and the event says a person sent it.
	vFix2 := e.replay(a.id, "PT-01")
	e.replayed(vFix2, false)
	if vFix2.Verdict.AttackHeld || !vFix2.Verdict.ControlWorks {
		t.Fatalf("the second replay of the fix: %+v", vFix2.Verdict)
	}
	if st := c.state(a.id, "PT-01"); !st.Offered || st.Replay != vFix2.ID {
		t.Fatalf("after the reopen and a new replay: %+v, want offered on %s", st, vFix2.ID)
	}
	status, body = c.closeVia(dashapi.InitiatorHumanDashboard, a.id, "PT-01")
	if status != http.StatusOK {
		t.Fatalf("a person's close: %d %v", status, body)
	}
	closed, _ = body["close"].(map[string]any)
	t.Logf("person's close: %d notice=%v", status, closed["notice"])
	evs = c.events(r1.ID)
	wantPerson := store.SecClosedByReplayDetail(vFix2.ID, a.id, vFix2.StartedAt, store.SecSenderPerson)
	if last := evs[len(evs)-1]; last.Kind != store.SecEventClosed || last.Detail != wantPerson || !strings.HasSuffix(last.Detail, " by human_dashboard") {
		t.Fatalf("the last event after a person's close: %+v, want closed %q", last, wantPerson)
	}
	t.Logf("closed event: %q", wantPerson)
	if st := c.state(a.id, "PT-01"); st.Closed == nil || st.Closed.By != store.SecSenderPerson || !strings.Contains(st.Notice, "from the dashboard") || strings.Contains(st.Notice, "could not tell") {
		t.Fatalf("the page after a person's close: %+v", st)
	}
	vFix, wantDetail = vFix2, wantPerson
	e.stopStandin(a.standin)

	t.Log("== 6. the flaw put back with the line moved; a later run finds it; the row reopens ==")
	c.edit(closeE2EFixA+closeE2EFixB, closeE2EFlawA+closeE2EFlawB)
	c.edit("def route_notes(h):\n", closeE2EAbove+"def route_notes(h):\n")
	movedLine := c.lineOf("title LIKE '%{q}%'")
	if movedLine == flawLine {
		t.Fatal("the line did not move")
	}
	t.Logf("the flaw moved from line %d to line %d", flawLine, movedLine)
	b := e.pentest("plain", replayE2EStartEnv)
	if w, rowB := h.importRun(b.id); w.Code != http.StatusOK || rowB.State != "imported" {
		t.Fatalf("import of the later run: %d %s", w.Code, w.Body)
	}
	placesB := c.places(b.id)
	if placesB["PT-01"].Key == placesA["PT-01"].Key {
		t.Fatalf("the later run's PT-01 has the same key as the first run's: the line move did not change the key, so the fallback was not needed (%s)", placesB["PT-01"].Key)
	}
	t.Logf("PT-01's key: first run %s..., later run %s... (the line is part of the key)", placesA["PT-01"].Key[:12], placesB["PT-01"].Key[:12])
	rowsB := c.rows()
	if len(rowsB) != 3 {
		t.Fatalf("%d rows after the later import, want still 3 (no duplicate): %+v", len(rowsB), rowsB)
	}
	r1b, ok := c.rowByKey(pt1Key)
	if !ok || r1b.ID != r1.ID {
		t.Fatalf("the first row is gone or re-keyed: %+v", rowsB)
	}
	if r1b.Status != "open" || r1b.Line != movedLine || r1b.ClosedAt != "" {
		t.Fatalf("PT-01's row after the later import: %+v, want open at line %d", r1b, movedLine)
	}
	for _, id := range []string{"PT-02", "PT-04"} {
		if r, ok := c.rowByKey(placesA[id].Key); !ok || r.ID == "" {
			t.Errorf("%s's row was re-keyed or replaced", id)
		}
	}
	evs = c.events(r1b.ID)
	last := evs[len(evs)-1]
	wantBack := store.SecReopenedAfterReplay + strings.TrimPrefix(wantDetail, store.SecClosedByReplay)
	if last.Kind != store.SecEventReopened || last.Detail != wantBack {
		t.Fatalf("the last event of the row: %+v, want reopened %q", last, wantBack)
	}
	t.Logf("reopened event: %q", last.Detail)
	back := c.state(a.id, "PT-01")
	if back.CameBack == nil || back.CameBack.Replay != vFix.ID || back.Status != "open" || back.Closed != nil || !strings.Contains(back.Notice, "Came back after a replay closed it") {
		t.Fatalf("the first run's page after the return: %+v", back)
	}
	c.words("the came-back notice", back.Notice)
	t.Logf("page says: %s", back.Notice)
	// The old replay predates the return: it cannot close the finding again.
	if back.Offered || back.Code != secassess.CloseReplayStale {
		t.Errorf("a replay older than the return is offered or has the wrong code: %+v", back)
	}
	// The later run's finding is found by the place its result reports, though the
	// row kept the first run's key.
	bst := c.state(b.id, "PT-01")
	if bst.Code == secassess.CloseNotTracked {
		t.Errorf("the later run's PT-01 reads as not tracked although its row exists: %+v", bst)
	}
	t.Logf("later run's PT-01: offered=%v code=%q status=%q", bst.Offered, bst.Code, bst.Status)

	t.Log("== 7. the retest card's route answers as it does today ==")
	code, out := h.launch(h.retestLaunchBody(secassesssvc.NewRunID(), b.id, "PT-01"))
	t.Logf("retest launch for run %s: %d %v", b.id, code, out)
	e.stopStandin(b.standin)
	e.noLeftovers("end of the close check")
}
