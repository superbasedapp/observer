//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_box_e2e_test.go is the end-to-end test of the box assessment with a
// fake sandbox node: the dashboard's own routes (plan, launch, the run list), the
// real cmd wiring (the facts, the run, the upload, the teardown) and a fake provider
// client that holds boxes in memory and reads a box's posture back from a script. No
// network is used and no real sandbox exists. The row the fake node stands for is NOT
// the row of any real backend: its id is borrowed only so the leftover list can build
// a client for it, and what makes it eligible is what it declares.

// boxNode is the fake sandbox node: boxes in memory, a scripted posture, scripted
// deletes.
type boxNode struct {
	*fakeBoxClient
	mu sync.Mutex
	// posture and postureErr are what the node says a box really got.
	posture    sandboxremote.Posture
	postureErr error
	// deleteErr fails every delete with it, leaving the box.
	deleteErr error
	// created counts boxes made.
	created atomic.Int32
	// script answers the commands a case scripts (a project's test command, the git
	// commands of a fetch, the review's call); it is read before the node's own
	// answers, and a false third result leaves the command to them.
	script func(b *fakeBox, argv []string) (out string, code int, ok bool)
	// profileExtraHost is one host more than asked that the node reports for a box
	// made from a profile (a sandbox that gave a box more network than asked for).
	profileExtraHost string
}

func newBoxNode() *boxNode {
	n := &boxNode{fakeBoxClient: newFakeBoxClient()}
	n.posture = sandboxremote.Posture{Network: "none", Isolation: vocab.ClassHWVM, Described: "a micro VM with no network"}
	n.execs = n.exec
	return n
}

func (n *boxNode) Create(ctx context.Context, spec sandboxremote.BoxSpec) (sandboxremote.BoxInfo, error) {
	n.created.Add(1)
	return n.fakeBoxClient.Create(ctx, spec)
}

func (n *boxNode) Posture(_ context.Context, id string) (sandboxremote.Posture, error) {
	n.record("posture")
	n.fakeBoxClient.mu.Lock()
	b := n.boxes[id]
	n.fakeBoxClient.mu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	if b != nil && b.spec.FromProfile && n.postureErr == nil {
		// A box made from a profile has a limited network: the hosts it was asked for,
		// plus the one more the case scripts.
		p := n.posture
		p.Network, p.HostsKnown = "limited", true
		p.Hosts = append([]string(nil), b.spec.AllowHosts...)
		if n.profileExtraHost != "" {
			p.Hosts = append(p.Hosts, n.profileExtraHost)
		}
		return p, nil
	}
	return n.posture, n.postureErr
}

func (n *boxNode) Delete(ctx context.Context, id string) error {
	n.mu.Lock()
	err := n.deleteErr
	n.mu.Unlock()
	if err != nil {
		n.record("delete")
		return err
	}
	return n.fakeBoxClient.Delete(ctx, id)
}

func (n *boxNode) setDeleteErr(err error) {
	n.mu.Lock()
	n.deleteErr = err
	n.mu.Unlock()
}

// exec answers the few commands the run issues to a box.
func (n *boxNode) exec(b *fakeBox, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
	argv := spec.Argv
	if n.script != nil {
		if out, code, ok := n.script(b, argv); ok {
			return newFakeProcess(out, code), nil
		}
	}
	switch {
	case len(argv) >= 3 && argv[0] == "/bin/sh" && strings.Contains(argv[2], `printf %s "$HOME"`):
		return newFakeProcess("/home/box", 0), nil
	case len(argv) >= 5 && argv[0] == "/bin/sh" && strings.Contains(argv[2], "wc -l"):
		return newFakeProcess(strconv.Itoa(len(n.filesUnder(b, argv[4])))+"\n", 0), nil
	case len(argv) > 1 && argv[0] == "sha256sum":
		var lines []string
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, p := range argv[1:] {
			if p == "--" {
				continue
			}
			data, ok := b.files[p]
			if !ok {
				return newFakeProcess("", 1), nil
			}
			sum := sha256.Sum256(data)
			lines = append(lines, hex.EncodeToString(sum[:])+"  "+p)
		}
		return newFakeProcess(strings.Join(lines, "\n")+"\n", 0), nil
	}
	return newFakeProcess("", 0), nil
}

// filesUnder are the files a box holds under a directory, by path relative to it.
func (n *boxNode) filesUnder(b *fakeBox, dir string) map[string][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string][]byte{}
	for p, data := range b.files {
		if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(dir, "/")+"/"); ok {
			out[rel] = data
		}
	}
	return out
}

// onlyBox returns the one box the node made.
func (n *boxNode) onlyBox(t *testing.T) *fakeBox {
	t.Helper()
	n.fakeBoxClient.mu.Lock()
	defer n.fakeBoxClient.mu.Unlock()
	if len(n.boxes) != 1 {
		t.Fatalf("the node holds %d boxes, want 1", len(n.boxes))
	}
	for _, b := range n.boxes {
		return b
	}
	return nil
}

func (n *boxNode) callList() []string {
	n.fakeBoxClient.mu.Lock()
	defer n.fakeBoxClient.mu.Unlock()
	return append([]string(nil), n.calls...)
}

// firstCall is the index of the first call with the prefix, -1 for none.
func firstCall(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// e2eFakeScan is the in-box scanner of the test: it reads the uploaded copy from the
// fake node and flags every line that calls eval, which is also what the daemon's
// per-run sample does. The real Opengrep driver is covered by its own tests.
func e2eFakeScan(node *boxNode, panicWith any, block <-chan struct{}) boxScanEngine {
	return boxScanEngine{
		avail: func(*boxWire, config.Config) dashapi.BoxEngineFact { return dashapi.BoxEngineFact{Available: true} },
		run: func(ctx context.Context, _ *assessBoxRun, s *boxSession) dashapi.BoxStepRaw {
			if panicWith != nil {
				panic(panicWith)
			}
			if block != nil {
				select {
				case <-block:
				case <-ctx.Done():
					return dashapi.BoxStepRaw{NotRunReason: "cancelled"}
				}
			}
			var found []dashapi.BoxFinding
			b, err := node.box(s.ID)
			if err != nil {
				return dashapi.BoxStepRaw{NotRunReason: "box_failed"}
			}
			files := node.filesUnder(b, s.L.Src)
			names := make([]string, 0, len(files))
			for p := range files {
				names = append(names, p)
			}
			sort.Strings(names)
			for _, p := range names {
				for i, line := range strings.Split(string(files[p]), "\n") {
					if strings.Contains(line, "eval(") {
						found = append(found, dashapi.BoxFinding{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: p, Line: i + 1, Message: "eval of a request value"})
					}
				}
			}
			return dashapi.BoxStepRaw{Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "fake-scan", Version: "0", Findings: found, Files: len(files)}
		},
	}
}

// e2ePending is an in-memory dashapi.PendingLaunches with the daemon's confirm rule
// (an agent's confirm is refused; a hold is single use).
type e2ePending struct {
	mu    sync.Mutex
	n     int
	holds map[string]dashapi.PendingLaunch
	start map[string]func(context.Context) (dashapi.PendingLaunchResult, error)
}

func newE2EPending() *e2ePending {
	return &e2ePending{holds: map[string]dashapi.PendingLaunch{}, start: map[string]func(context.Context) (dashapi.PendingLaunchResult, error){}}
}

func (f *e2ePending) Hold(p dashapi.PendingLaunch, start func(context.Context) (dashapi.PendingLaunchResult, error)) (dashapi.PendingLaunch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	p.ID = fmt.Sprintf("pend-%d", f.n)
	f.holds[p.ID], f.start[p.ID] = p, start
	return p, nil
}

func (f *e2ePending) List() []dashapi.PendingLaunch {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []dashapi.PendingLaunch
	for _, p := range f.holds {
		out = append(out, p)
	}
	return out
}

func (f *e2ePending) Confirm(ctx context.Context, id, who string) (dashapi.PendingLaunch, dashapi.PendingLaunchResult, error) {
	if who == dashapi.InitiatorAgent {
		return dashapi.PendingLaunch{}, dashapi.PendingLaunchResult{}, &dashapi.PendingLaunchError{Code: dashapi.PendingCodeConfirmRefused, Message: "an agent may not confirm"}
	}
	f.mu.Lock()
	p, ok := f.holds[id]
	start := f.start[id]
	delete(f.holds, id)
	f.mu.Unlock()
	if !ok {
		return dashapi.PendingLaunch{}, dashapi.PendingLaunchResult{}, &dashapi.PendingLaunchError{Code: dashapi.PendingCodeNotFound, Message: "no such hold"}
	}
	res, err := start(ctx)
	return p, res, err
}

func (f *e2ePending) Reject(id string) (dashapi.PendingLaunch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.holds[id]
	if !ok {
		return dashapi.PendingLaunch{}, &dashapi.PendingLaunchError{Code: dashapi.PendingCodeNotFound, Message: "no such hold"}
	}
	delete(f.holds, id)
	return p, nil
}

// boxE2E is one test's machine: a home, a project, a dashboard over the real wire and
// the fake node.
type boxE2E struct {
	t       *testing.T
	home    string
	obs     string
	root    string
	hash    string
	node    *boxNode
	ts      *httptest.Server
	pending *e2ePending
	caller  atomic.Value // string: the initiator the launch caller reports
	cancel  context.CancelFunc
	rows    func(config.Config) []boxRowDef
	// db is the machine's store handle (the tests that read what the import kept).
	db *sql.DB
}

// e2eFullDuties declares every duty of the box assessment.
var e2eFullDuties = sandboxbackend.BoxAssess{Exec: true, Upload: true, NetReadBack: true, IsoReadBack: true}

// e2eRow is the fake node's row: a remote row that can make a box with no network
// and declares every duty; its id is borrowed (see the file comment).
func e2eRow(node *boxNode, declared sandboxbackend.BoxAssess, dailyMinutes int) boxRowDef {
	return boxRowDef{
		ID: sandboxremote.VendorE2B, Label: "Fake Sandbox Co", Remote: true, NetNone: true, Declared: declared, Connected: true,
		Caps: hostedSpendCaps{DailyBoxMinutes: dailyMinutes},
		Open: func(context.Context) (boxConn, error) {
			return boxConn{Client: node, Provider: sandboxremote.VendorE2B, Endpoint: "https://api.e2b.app", Region: "us-west-1"}, nil
		},
	}
}

// newBoxE2E builds the machine. cfgBody is the [security.assessments] body.
func newBoxE2E(t *testing.T, cfgBody string, rowsFor func(node *boxNode) []boxRowDef) *boxE2E {
	t.Helper()
	return newBoxE2EWith(t, cfgBody, rowsFor, boxE2EOptions{})
}

// boxE2EOptions are the parts of the machine only some tests need.
type boxE2EOptions struct {
	// ImportWired wires the dashboard's SARIF import as the daemon wires it
	// (the real sarifImportDash over this machine's store, the opt-in rule and
	// the components service) and selects security.code and
	// security.scan.sarif-import, so a box run's own findings file can be taken
	// in through POST /api/security/assessments/import.
	ImportWired bool
	// ExtraFiles are more project files, by relative path, written before the
	// project is read for the plan.
	ExtraFiles map[string]string
	// ComponentsAdd are more component ids the machine selects under
	// [components] add, after the two ImportWired selects. A test whose answers
	// depend on a component an edition does not select by default (the managed
	// edition starts without the dependency scanner) pins it here, so the answers
	// are the same in every edition.
	ComponentsAdd []string
}

// newBoxE2EWith is newBoxE2E with the options.
func newBoxE2EWith(t *testing.T, cfgBody string, rowsFor func(node *boxNode) []boxRowDef, opt boxE2EOptions) *boxE2E {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("OBSERVER_DASHBOARD_ADDR", "")
	obs := filepath.Join(home, ".observer")
	if err := os.MkdirAll(obs, 0o700); err != nil {
		t.Fatal(err)
	}
	hostedTestEnv(t, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_boxassess"})
	node := newBoxNode()
	old, had := hostedVendorRegs[sandboxremote.VendorE2B]
	hostedVendorRegs[sandboxremote.VendorE2B] = hostedVendorReg{vendor: sandboxremote.VendorE2B, newClient: func(sandboxremote.Credential, string) (sandboxremote.Client, error) { return node, nil }}
	t.Cleanup(func() {
		if had {
			hostedVendorRegs[sandboxremote.VendorE2B] = old
		} else {
			delete(hostedVendorRegs, sandboxremote.VendorE2B)
		}
	})
	savedEngines := boxScanEngines["sast"]
	boxScanEngines["sast"] = e2eFakeScan(node, nil, nil)
	t.Cleanup(func() { boxScanEngines["sast"] = savedEngines })

	// The project: a few files the scan flags, one it must not copy.
	root := filepath.Join(home, "app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	var big strings.Builder
	for i := 0; i < 1100; i++ {
		fmt.Fprintf(&big, "x%d = eval(request.args['a%d'])\n", i, i)
	}
	for name, body := range map[string]string{
		"app.py":    "from flask import request\nvalue = eval(request.args['v'])\n",
		"big.py":    big.String(),
		"README.md": "# demo\n",
		".env":      "API_KEY=never-copied\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range opt.ExtraFiles {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dbPath := filepath.Join(home, "observer.db")
	cfgPath := filepath.Join(home, "config.toml")
	body := "[observer]\ndb_path = " + strconv.Quote(dbPath) + "\n[security.assessments]\n" + cfgBody
	var addComponents []string
	if opt.ImportWired {
		addComponents = append(addComponents, "security.code", "security.scan.sarif-import")
	}
	addComponents = append(addComponents, opt.ComponentsAdd...)
	if len(addComponents) > 0 {
		quoted := make([]string, len(addComponents))
		for i, id := range addComponents {
			quoted[i] = strconv.Quote(id)
		}
		body += "\n[components]\nadd = [" + strings.Join(quoted, ", ") + "]\n"
	}
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(context.Background(), db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := store.New(database).Ingest(context.Background(), []models.ToolEvent{{
		SourceFile: "f", SourceEventID: "e1", SessionID: "sA", ProjectRoot: root, Timestamp: time.Now().UTC().Add(-time.Hour),
		Tool: models.ToolClaudeCode, ActionType: models.ActionReadFile, Target: "app.py", Success: true,
	}}, nil, store.IngestOptions{}); err != nil {
		t.Fatal(err)
	}

	e := &boxE2E{t: t, home: home, obs: obs, root: root, hash: secposture.ProjectRootHash(root), node: node, pending: newE2EPending(), db: database}
	e.caller.Store(dashapi.InitiatorHumanDashboard)
	e.rows = func(config.Config) []boxRowDef { return []boxRowDef{e2eRow(node, e2eFullDuties, 200)} }
	if rowsFor != nil {
		e.rows = func(config.Config) []boxRowDef { return rowsFor(node) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	t.Cleanup(cancel)
	wire := newBoxWire(ctx, cfg, cfgPath, nil, func(c config.Config) []boxRowDef { return e.rows(c) })
	dopt := dashboard.Options{
		DB: database, DBPath: dbPath, ConfigPath: cfgPath, Box: wire.seam(), PendingLaunches: e.pending,
		LaunchCaller: func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
			who, _ := e.caller.Load().(string)
			if who == dashapi.InitiatorAgent {
				return who, "sess-parent"
			}
			return who, ""
		},
	}
	if opt.ImportWired {
		dopt.SARIFImport = sarifImportDash(database)
		dopt.SecuritySelected = securitySelected
		dopt.Components = dashboardComponents(cfgPath, database)
	}
	srv, err := dashboard.New(dopt)
	if err != nil {
		t.Fatal(err)
	}
	e.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(e.ts.Close)
	return e
}

// call sends one request as a person at this machine's own address.
func (e *boxE2E) call(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = "127.0.0.1:8080"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(setupApplyConfirmHeader, "tok")
	req.AddCookie(&http.Cookie{Name: setupApplyConfirmCookie, Value: "tok"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// e2ePlan is the part of the plan the tests read.
type e2ePlan struct {
	RunID  string `json:"run_id"`
	OK     bool   `json:"ok"`
	Rule   string `json:"rule"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Box    struct {
		Enabled   bool   `json:"enabled"`
		Available bool   `json:"available"`
		Provider  string `json:"provider"`
		Scope     string `json:"scope"`
		Minutes   int    `json:"minutes"`
		Steps     []struct {
			ID   string `json:"id"`
			Runs bool   `json:"runs"`
		} `json:"steps"`
		Rows []struct {
			ID       string `json:"id"`
			Label    string `json:"label"`
			Eligible bool   `json:"eligible"`
			Code     string `json:"code"`
			Reason   string `json:"reason"`
			Chosen   bool   `json:"chosen"`
		} `json:"rows"`
		Upload struct {
			Files    int   `json:"files"`
			Bytes    int64 `json:"bytes"`
			Excluded int   `json:"excluded"`
		} `json:"upload"`
		Consent []string `json:"consent"`
	} `json:"box"`
}

func (e *boxE2E) plan(query string) e2ePlan {
	e.t.Helper()
	code, raw := e.call(http.MethodGet, "/api/security/assessments/plan?kind=box_assessment&project="+e.hash+query, nil)
	if code != http.StatusOK {
		e.t.Fatalf("plan: %d %s", code, raw)
	}
	var p e2ePlan
	if err := json.Unmarshal(raw, &p); err != nil {
		e.t.Fatalf("plan: %v (%s)", err, raw)
	}
	return p
}

// launch posts the launch a person's dialog posts for the plan, with consent.
func (e *boxE2E) launch(p e2ePlan, consent bool, sandbox ...string) (int, []byte) {
	e.t.Helper()
	req := secassess.BoxRequest{Consent: consent, Confirm: p.Box.Scope}
	if len(sandbox) > 0 {
		req.Sandbox = sandbox[0]
	}
	return e.call(http.MethodPost, "/api/security/assessments/launch", map[string]any{
		"assessment": "box_assessment", "project_root_hash": e.hash, "run_id": p.RunID, "box": req,
	})
}

// e2eRun is the box part of a run's row.
type e2eRun struct {
	ID  string `json:"id"`
	Box *struct {
		Phase       string `json:"phase"`
		Provider    string `json:"provider"`
		StopWhy     string `json:"stop_why"`
		BoxesGone   bool   `json:"boxes_gone"`
		BoxLeftover bool   `json:"box_leftover"`
		Findings    int    `json:"findings"`
		Files       int    `json:"files"`
		Minutes     int    `json:"minutes"`
		Posture     *struct {
			Network   string   `json:"network"`
			Isolation string   `json:"isolation"`
			Hosts     []string `json:"hosts"`
			Accepted  bool     `json:"accepted"`
			Code      string   `json:"code"`
			Reason    string   `json:"reason"`
		} `json:"posture"`
		Results []struct {
			Step       string         `json:"step"`
			Status     string         `json:"status"`
			Reason     string         `json:"reason"`
			Findings   int            `json:"findings"`
			Words      string         `json:"words"`
			Files      int            `json:"files"`
			FilesGiven int            `json:"files_given"`
			Copied     int            `json:"copied"`
			Skipped    map[string]int `json:"skipped"`
		} `json:"results"`
		EndedAt *time.Time `json:"ended_at"`
	} `json:"box"`
}

// waitEnded polls the run list until the run has ended.
func (e *boxE2E) waitEnded(runID string) e2eRun {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		code, raw := e.call(http.MethodGet, "/api/security/assessments", nil)
		if code == http.StatusOK {
			var l struct {
				Runs []e2eRun `json:"runs"`
			}
			if err := json.Unmarshal(raw, &l); err != nil {
				e.t.Fatal(err)
			}
			for _, r := range l.Runs {
				if r.ID == runID && r.Box != nil && r.Box.EndedAt != nil {
					return r
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("run %s did not end", runID)
	return e2eRun{}
}

func (r e2eRun) step(t *testing.T, id string) (status, reason string, findings int) {
	t.Helper()
	for _, s := range r.Box.Results {
		if s.Step == id {
			return s.Status, s.Reason, s.Findings
		}
	}
	t.Fatalf("no result for step %s in %+v", id, r.Box.Results)
	return "", "", 0
}

// runFolderFile reads a result file of a run from the project's run folder.
func (e *boxE2E) runFolderFile(runID, name string) []byte {
	e.t.Helper()
	p := secassess.ResultPaths(runID)
	rel := p.Report
	if name == "sarif" {
		rel = p.SARIF
	}
	raw, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(rel)))
	if err != nil {
		e.t.Fatalf("run folder file %s: %v", name, err)
	}
	return raw
}

func (e *boxE2E) leftovers() []sandboxremote.Leftover { return hostedLeftoverList(e.obs) }

// TestBoxAssessmentE2EHappyPath: plan, a person's launch with consent, the box made on
// the fake node, its posture read back, the files uploaded, the scan and the secrets
// step run, every finding kept, and the box deleted.
func TestBoxAssessmentE2EHappyPath(t *testing.T) {
	e := newBoxE2E(t, "box_enabled = true\n", nil)
	p := e.plan("")
	if !p.OK || p.Box.Provider != "Fake Sandbox Co" || p.Box.Scope == "" || !p.Box.Available {
		t.Fatalf("plan = %+v", p)
	}
	if len(p.Box.Rows) != 1 || !p.Box.Rows[0].Eligible || !p.Box.Rows[0].Chosen {
		t.Fatalf("rows = %+v", p.Box.Rows)
	}
	// The consent text says what leaves, to whom and that the box is deleted.
	consent := strings.Join(p.Box.Consent, "\n")
	for _, want := range []string{"leaves this machine", "Fake Sandbox Co", "deleted"} {
		if !strings.Contains(consent, want) {
			t.Errorf("the consent text lacks %q:\n%s", want, consent)
		}
	}
	// Nothing has been made or sent by planning.
	if e.node.created.Load() != 0 {
		t.Fatal("a plan made a box")
	}
	if code, raw := e.launch(p, false); code == http.StatusOK {
		t.Fatalf("a launch without consent started: %s", raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused launch made a box")
	}
	if code, raw := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	b := run.Box
	if b.Phase != "ended" || b.StopWhy != "" || !b.BoxesGone || b.BoxLeftover {
		t.Fatalf("box view = %+v", b)
	}
	if b.Posture == nil || !b.Posture.Accepted || b.Posture.Network != "none" || b.Posture.Isolation != "hw_vm" {
		t.Fatalf("posture = %+v", b.Posture)
	}
	status, _, n := run.step(t, "sast")
	// The project's files and the per-run sample were scanned in the box; the sample's
	// own finding is taken out, and nothing else is cut: 1100 lines of big.py + app.py.
	if status != "found" || n != 1101 || b.Findings != 1101 {
		t.Fatalf("sast = %s %d, total %d, want found 1101 (none capped)", status, n, b.Findings)
	}
	if s, _, _ := run.step(t, "secrets"); s != "none_reported" && s != "found" {
		t.Errorf("secrets = %s", s)
	}

	// The node saw: create, posture read-back, then the upload, then the delete.
	calls := e.node.callList()
	create, posture, write, del := firstCall(calls, "create"), firstCall(calls, "posture"), firstCall(calls, "write"), firstCall(calls, "delete")
	if create != 0 || posture <= create || write <= posture || del <= write {
		t.Fatalf("call order = %v", calls)
	}
	box := e.node.onlyBox(t)
	if !box.deleted {
		t.Error("the box was not deleted")
	}
	if box.spec.Tier != vocab.TierNone {
		t.Errorf("the box was asked for tier %q, want none", box.spec.Tier)
	}
	if len(box.spec.Env) != 0 {
		t.Errorf("the box was given an environment: %v", box.spec.Env)
	}
	// Only the project's own files went in (never the environment file or any key).
	for p, data := range box.files {
		if strings.HasSuffix(p, ".env") || bytes.Contains(data, []byte("never-copied")) || strings.Contains(p, "e2b_FAKEKEY") {
			t.Errorf("the box holds %s", p)
		}
	}
	if _, ok := box.files["/home/box/assess-src/app.py"]; !ok {
		t.Errorf("app.py was not uploaded: %d files", len(box.files))
	}
	// The teardown record is gone and nothing is left over.
	if recs := hostedLoadRecords(e.obs); len(recs) != 0 {
		t.Errorf("teardown records left: %+v", recs)
	}
	if l := e.leftovers(); len(l) != 0 {
		t.Errorf("leftovers: %+v", l)
	}
	// The results came through the module's own paths: every finding is in the SARIF
	// file and the report says the same count.
	var sarif struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(e.runFolderFile(p.RunID, "sarif"), &sarif); err != nil || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 1101 {
		t.Fatalf("sarif: %v, %d runs", err, len(sarif.Runs))
	}
	if report := string(e.runFolderFile(p.RunID, "report")); !strings.Contains(report, "Fake Sandbox Co") {
		t.Errorf("the report does not name the provider")
	}
}

// TestBoxAssessmentE2ESecretsStepSaysTheFilesItDidNotRead: a project with a binary file in it,
// run through the real route. The secrets step reads the text files and skips the binary one, so
// the run row's status reads "no findings reported in N of M files" with the counts as data
// (files read, files given, the skipped count by closed reason), never a bare status.
func TestBoxAssessmentE2ESecretsStepSaysTheFilesItDidNotRead(t *testing.T) {
	e := newBoxE2EWith(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", nil, boxE2EOptions{ExtraFiles: map[string]string{"blob.bin": "\x00\x01\x02 not text"}})
	p := e.plan("")
	if !p.OK {
		t.Fatalf("plan = %+v", p)
	}
	if code, raw := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	var step *struct {
		Step       string         `json:"step"`
		Status     string         `json:"status"`
		Reason     string         `json:"reason"`
		Findings   int            `json:"findings"`
		Words      string         `json:"words"`
		Files      int            `json:"files"`
		FilesGiven int            `json:"files_given"`
		Copied     int            `json:"copied"`
		Skipped    map[string]int `json:"skipped"`
	}
	for i := range run.Box.Results {
		if run.Box.Results[i].Step == "secrets" {
			step = &run.Box.Results[i]
		}
	}
	if step == nil {
		t.Fatalf("no secrets step in %+v", run.Box.Results)
	}
	if step.Status != "none_reported" {
		t.Fatalf("secrets = %s (%s), want none_reported", step.Status, step.Reason)
	}
	if step.FilesGiven < 2 || step.Files != step.FilesGiven-1 || step.Skipped["binary"] != 1 || len(step.Skipped) != 1 {
		t.Fatalf("secrets read %d of %d files, skipped %v; want every file but the binary one", step.Files, step.FilesGiven, step.Skipped)
	}
	if want := fmt.Sprintf("no findings reported in %d of %d files", step.Files, step.FilesGiven); step.Words != want {
		t.Fatalf("words = %q, want %q", step.Words, want)
	}
	// The secrets step reads the copy's files on this machine and does not say how many were
	// copied: its words have no copied count.
	if step.Copied != 0 || strings.Contains(step.Words, "copied") {
		t.Fatalf("secrets step carries a copied count: %d, %q", step.Copied, step.Words)
	}
	if report := string(e.runFolderFile(p.RunID, "report")); !strings.Contains(report, fmt.Sprintf("no findings reported in %d of %d files", step.Files, step.FilesGiven)) {
		t.Errorf("the report's step row does not carry the files read:\n%s", report)
	}
}

// TestBoxAssessmentE2EPostureRefusedBeforeUpload: a box that got more network or less
// isolation than asked, or whose posture cannot be read, is deleted before any file
// goes in and nothing runs in it. The request is never what is trusted.
func TestBoxAssessmentE2EPostureRefusedBeforeUpload(t *testing.T) {
	for _, tc := range []struct {
		name     string
		posture  sandboxremote.Posture
		err      error
		wantCode string
	}{
		{"an extra host", sandboxremote.Posture{Network: "limited", Hosts: []string{"files.example.invalid"}, HostsKnown: true, Isolation: vocab.ClassHWVM}, nil, secassess.BoxRefusalPostureNetwork},
		{"an open network", sandboxremote.Posture{Network: "open", Isolation: vocab.ClassHWVM}, nil, secassess.BoxRefusalPostureNetwork},
		{"weaker isolation", sandboxremote.Posture{Network: "none", Isolation: vocab.ClassContainer}, nil, secassess.BoxRefusalPostureIso},
		{"a posture that says nothing", sandboxremote.Posture{}, nil, secassess.BoxRefusalPostureUnknown},
		{"a posture that cannot be read", sandboxremote.Posture{}, errors.New("node unreachable"), secassess.BoxRefusalPostureUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBoxE2E(t, "box_enabled = true\n", nil)
			e.node.posture, e.node.postureErr = tc.posture, tc.err
			p := e.plan("")
			if code, raw := e.launch(p, true); code != http.StatusOK {
				t.Fatalf("launch = %d %s", code, raw)
			}
			run := e.waitEnded(p.RunID)
			b := run.Box
			if b.StopWhy != secassess.BoxStopPostureRefused || !b.BoxesGone || b.BoxLeftover {
				t.Fatalf("box view = %+v", b)
			}
			if b.Posture == nil || b.Posture.Accepted || b.Posture.Code != tc.wantCode || b.Posture.Reason == "" {
				t.Fatalf("posture = %+v, want refused with %s and a reason", b.Posture, tc.wantCode)
			}
			status, reason, _ := run.step(t, "sast")
			if status != "not_run" || reason != secassess.BoxStopPostureRefused {
				t.Errorf("sast = %s %s", status, reason)
			}
			// Deleted before anything was uploaded or run in it.
			calls := e.node.callList()
			if firstCall(calls, "write") != -1 || firstCall(calls, "exec") != -1 {
				t.Errorf("something went into the refused box: %v", calls)
			}
			if !e.node.onlyBox(t).deleted || firstCall(calls, "delete") == -1 {
				t.Errorf("the refused box was not deleted: %v", calls)
			}
			if l := e.leftovers(); len(l) != 0 {
				t.Errorf("leftovers: %+v", l)
			}
		})
	}
}

// TestBoxAssessmentE2EFailedDeleteIsALeftover: a box that cannot be confirmed deleted
// is said so, stays in the hosted leftover list, and is deleted from there.
func TestBoxAssessmentE2EFailedDeleteIsALeftover(t *testing.T) {
	e := newBoxE2E(t, "box_enabled = true\n", nil)
	e.node.setDeleteErr(errors.New("the node refused the delete"))
	p := e.plan("")
	if code, raw := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if run.Box.BoxesGone || !run.Box.BoxLeftover {
		t.Fatalf("box view = %+v, want a box not confirmed deleted", run.Box)
	}
	// The findings still came back, whatever the delete did.
	if _, _, n := run.step(t, "sast"); n != 1101 {
		t.Errorf("sast findings = %d", n)
	}
	list := e.leftovers()
	if len(list) != 1 || list[0].Provider != sandboxremote.VendorE2B || !strings.HasSuffix(list[0].RunID, "-scan") {
		t.Fatalf("leftovers = %+v", list)
	}
	if e.node.onlyBox(t).deleted {
		t.Fatal("the box was deleted though the node refused")
	}
	// The person clears it from the list once the node answers.
	e.node.setDeleteErr(nil)
	if err := hostedDeleteLeftover(context.Background(), e.obs, list[0].RunID); err != nil {
		t.Fatal(err)
	}
	if !e.node.onlyBox(t).deleted || len(e.leftovers()) != 0 {
		t.Error("the leftover was not deleted")
	}
}

// TestBoxAssessmentE2EDailyLimit: the daily box-minute limit of the terminals' own
// ledger applies: what is left lowers the box's lifetime, and none left refuses the
// plan and the launch before any box is made.
func TestBoxAssessmentE2EDailyLimit(t *testing.T) {
	fill := func(t *testing.T, e *boxE2E, used int) {
		t.Helper()
		now := time.Now()
		if err := hostedUpdateLedger(e.obs, now, func(l *sandboxremote.Ledger) error {
			l.Reserve(sandboxremote.VendorE2B, sandboxremote.DayOf(now), "earlier-run", used)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("what is left lowers the lifetime", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		fill(t, e, 190) // 10 of 200 minutes left; the setting asks for 15
		p := e.plan("")
		if !p.OK || p.Box.Minutes != 10 {
			t.Fatalf("plan = ok %v minutes %d", p.OK, p.Box.Minutes)
		}
		if code, raw := e.launch(p, true); code != http.StatusOK {
			t.Fatalf("launch = %d %s", code, raw)
		}
		e.waitEnded(p.RunID)
		if got := e.node.onlyBox(t).spec.TimeoutSeconds; got != 600 {
			t.Errorf("the box was made with a %d second lifetime, want 600", got)
		}
	})
	t.Run("none left refuses", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		fill(t, e, 198)
		p := e.plan("")
		if p.OK || p.Code != secassess.BoxRefusalDailyCap || !strings.Contains(p.Reason, "daily limit") {
			t.Fatalf("plan = %+v", p)
		}
		code, raw := e.launch(p, true)
		if code != http.StatusConflict || !strings.Contains(string(raw), secassess.BoxRefusalDailyCap) {
			t.Fatalf("launch = %d %s", code, raw)
		}
		if e.node.created.Load() != 0 {
			t.Error("a box was made past the daily limit")
		}
	})
}

// TestBoxAssessmentE2EAgentLaunchIsHeld: a launch an agent's shell makes starts
// nothing and is held for a person; the agent cannot confirm it; the person's
// confirm starts the run.
func TestBoxAssessmentE2EAgentLaunchIsHeld(t *testing.T) {
	e := newBoxE2E(t, "box_enabled = true\n", nil)
	p := e.plan("")
	e.caller.Store(dashapi.InitiatorAgent)
	code, raw := e.launch(p, true)
	if code != http.StatusAccepted {
		t.Fatalf("an agent's launch = %d %s, want 202 held", code, raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("an agent's launch made a box")
	}
	holds := e.pending.List()
	if len(holds) != 1 {
		t.Fatalf("holds = %+v", holds)
	}
	if _, _, err := e.pending.Confirm(context.Background(), holds[0].ID, dashapi.InitiatorAgent); err == nil {
		t.Fatal("an agent confirmed its own held launch")
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused confirm made a box")
	}
	// A person confirms: the held launch is replayed and runs to its end.
	if _, _, err := e.pending.Confirm(context.Background(), holds[0].ID, dashapi.InitiatorHumanDashboard); err != nil {
		t.Fatal(err)
	}
	run := e.waitEnded(p.RunID)
	if !run.Box.BoxesGone || run.Box.StopWhy != "" {
		t.Fatalf("box view = %+v", run.Box)
	}
}

// TestBoxAssessmentE2EOffByDefault: with the default config nothing is offered, and
// nothing runs, makes a box or leaves the machine.
func TestBoxAssessmentE2EOffByDefault(t *testing.T) {
	e := newBoxE2E(t, "", nil)
	p := e.plan("")
	if p.OK || p.Box.Enabled || p.Code != secassess.BoxRefusalOff || p.Reason == "" {
		t.Fatalf("plan = %+v", p)
	}
	code, raw := e.launch(p, true)
	if code != http.StatusConflict || !strings.Contains(string(raw), secassess.BoxRefusalOff) {
		t.Fatalf("launch = %d %s", code, raw)
	}
	if calls := e.node.callList(); len(calls) != 0 {
		t.Errorf("the node was called: %v", calls)
	}
	// Turned on but with no sandbox that can run it, the kind is still not offered.
	e2 := newBoxE2E(t, "box_enabled = true\n", func(*boxNode) []boxRowDef { return nil })
	p2 := e2.plan("")
	if p2.OK || p2.Code != secassess.BoxRefusalNoRow || p2.Reason == "" {
		t.Fatalf("plan with no sandbox = %+v", p2)
	}
}

// TestBoxAssessmentE2ERowIsChosenByWhatItDeclares: of two fake rows neither of which is
// a named backend, the one declaring every duty is used and the one lacking a duty is
// refused with its reason, when it is named and when it is not.
func TestBoxAssessmentE2ERowIsChosenByWhatItDeclares(t *testing.T) {
	missing := e2eFullDuties
	missing.IsoReadBack = false
	e := newBoxE2E(t, "box_enabled = true\n", func(node *boxNode) []boxRowDef {
		weak := e2eRow(node, missing, 200)
		weak.ID, weak.Label = "zz-weak", "Weak Sandbox Co"
		return []boxRowDef{e2eRow(node, e2eFullDuties, 200), weak}
	})
	p := e.plan("")
	if !p.OK || p.Box.Provider != "Fake Sandbox Co" {
		t.Fatalf("plan = %+v", p)
	}
	for _, r := range p.Box.Rows {
		switch r.ID {
		case "zz-weak":
			if r.Eligible || r.Code != secassess.BoxRefusalRowIneligible || !strings.Contains(r.Reason, "isolation") {
				t.Errorf("the row lacking a duty = %+v", r)
			}
		default:
			if !r.Eligible || !r.Chosen {
				t.Errorf("the full row = %+v", r)
			}
		}
	}
	named := e.plan("&sandbox=zz-weak")
	if named.OK || named.Code != secassess.BoxRefusalRowIneligible || !strings.Contains(named.Reason, "Weak Sandbox Co") || !strings.Contains(named.Reason, "isolation") {
		t.Fatalf("plan naming the weak row = %+v", named)
	}
	if code, _ := e.launch(named, true, "zz-weak"); code != http.StatusConflict {
		t.Errorf("a launch on the weak row = %d", code)
	}
	if e.node.created.Load() != 0 {
		t.Error("a box was made on a row that lacks a duty")
	}
}

// TestBoxAssessmentE2EPanicAndCancelDeleteTheBox: a scanner that panics, and a daemon
// that stops mid-run, both end with the box deleted and no record left.
func TestBoxAssessmentE2EPanicAndCancelDeleteTheBox(t *testing.T) {
	t.Run("panic", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		boxScanEngines["sast"] = e2eFakeScan(e.node, "the scanner blew up", nil)
		p := e.plan("")
		if code, raw := e.launch(p, true); code != http.StatusOK {
			t.Fatalf("launch = %d %s", code, raw)
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) && !(e.node.created.Load() == 1 && e.node.onlyBox(t).deleted) {
			time.Sleep(50 * time.Millisecond)
		}
		if !e.node.onlyBox(t).deleted {
			t.Fatal("the box of a run that panicked was not deleted")
		}
		if recs := hostedLoadRecords(e.obs); len(recs) != 0 {
			t.Errorf("records left: %+v", recs)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		block := make(chan struct{})
		defer close(block)
		boxScanEngines["sast"] = e2eFakeScan(e.node, nil, block)
		p := e.plan("")
		if code, raw := e.launch(p, true); code != http.StatusOK {
			t.Fatalf("launch = %d %s", code, raw)
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) && firstCall(e.node.callList(), "write") == -1 {
			time.Sleep(20 * time.Millisecond)
		}
		e.cancel() // the daemon stops
		run := e.waitEnded(p.RunID)
		if !run.Box.BoxesGone || run.Box.BoxLeftover {
			t.Fatalf("box view = %+v", run.Box)
		}
		if !e.node.onlyBox(t).deleted {
			t.Fatal("the box of a stopped run was not deleted")
		}
		if recs := hostedLoadRecords(e.obs); len(recs) != 0 {
			t.Errorf("records left: %+v", recs)
		}
	})
}

// TestHostedBoxRowsOfferOnlyRowsThatDeclareTheDuties: the production row source offers a
// hosted driver only when its registry row declares a duty of the box assessment, so a
// connected driver that declares none (and so cannot be told to read a box back) is
// at most listed as not built, never offered.
func TestHostedBoxRowsOfferOnlyRowsThatDeclareTheDuties(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	hostedTestEnv(t, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_rows", "DAYTONA_API_KEY": "d", "INSTABOX_API_KEY": "ibk_FAKEKEY_rows"})
	cfg := config.Default()
	for _, d := range hostedBoxRows(cfg) {
		if d.NotBuilt {
			if ok, _, _ := secassess.BoxEligibleRow(boxFactsOfRow(d)); ok || d.Declared != (sandboxbackend.BoxAssess{}) {
				t.Errorf("row %s is listed as not built but could be chosen", d.ID)
			}
			continue
		}
		if d.Declared == (sandboxbackend.BoxAssess{}) {
			t.Errorf("row %s is offered and declares no duty", d.ID)
		}
		if d.ID == sandboxremote.VendorE2B {
			t.Errorf("row %s declares no box assessment duty and must not be offered", d.ID)
		}
	}
}

// boxFactsOfRow is the pure core's reading of one row, as the dashboard makes it.
func boxFactsOfRow(d boxRowDef) secassess.BoxRowFacts {
	f := d.factOf(15, 0)
	return secassess.BoxRowFacts{
		ID: f.ID, Label: f.Label, Remote: f.Remote, Exec: f.Exec, Upload: f.Upload, NetNone: f.NetNone,
		NetReadBack: f.NetReadBack, IsoReadBack: f.IsoReadBack, Connected: f.Connected, Enabled: f.Enabled, NotBuilt: f.NotBuilt,
	}
}

// TestBoxAssessmentCodeNamesNoBackend: no source file of the box assessment tests a
// backend's name; a row is chosen only by what it declares.
func TestBoxAssessmentCodeNamesNoBackend(t *testing.T) {
	var files []string
	for _, glob := range []string{"security_assess_box_*.go", "../../internal/secassess/box*.go", "../../internal/secassesssvc/box_*.go", "../../internal/boxexec/*.go"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 10 {
		t.Fatalf("only %d files found; the check would be vacuous", len(files))
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(bytes.ToLower(raw), []byte("sandhold")) {
			t.Errorf("%s names a backend", f)
		}
	}
}

// boxCLIAgainst points `observer security assess box` at this test's dashboard.
func (e *boxE2E) boxCLIAgainst() {
	e.t.Helper()
	saved := resolveDaemonHandoff
	e.t.Cleanup(func() { resolveDaemonHandoff = saved })
	resolveDaemonHandoff = func(context.Context, string) daemonTarget {
		return daemonTarget{Base: e.ts.URL, Use: true, Listening: true}
	}
}

// TestBoxCLIEndToEnd: the command line does what the page does, through the daemon's
// own routes: the plan and its consent sentences first, nothing without --consent,
// the held status for an agent's launch, and the whole run with --wait.
func TestBoxCLIEndToEnd(t *testing.T) {
	ctx := context.Background()
	t.Run("plan only sends nothing", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		e.boxCLIAgainst()
		var out bytes.Buffer
		if err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, planOnly: true, timeout: time.Minute}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Fake Sandbox Co", "leaves this machine", "upload:", "deleted"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("the plan lacks %q:\n%s", want, out.String())
			}
		}
		if e.node.created.Load() != 0 {
			t.Error("a plan made a box")
		}
	})
	t.Run("nothing starts without consent", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, timeout: time.Minute})
		if err == nil || !strings.Contains(err.Error(), "--consent") {
			t.Fatalf("err = %v", err)
		}
		if e.node.created.Load() != 0 {
			t.Error("a launch without consent made a box")
		}
	})
	t.Run("off by default", func(t *testing.T) {
		e := newBoxE2E(t, "", nil)
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, consent: true, timeout: time.Minute})
		if err == nil || !strings.Contains(err.Error(), secassess.BoxRefusalOff) {
			t.Fatalf("err = %v", err)
		}
		if len(e.node.callList()) != 0 {
			t.Error("the node was called")
		}
	})
	t.Run("a run with consent and wait", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, consent: true, wait: true, timeout: time.Minute})
		if err != nil {
			t.Fatalf("err = %v\n%s", err, out.String())
		}
		for _, want := range []string{"boxes deleted: true", "1101 findings", "sast", "secrets"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("the result lacks %q:\n%s", want, out.String())
			}
		}
		if !e.node.onlyBox(t).deleted {
			t.Error("the box was not deleted")
		}
	})
	t.Run("an agent's launch is held and the verb says so", func(t *testing.T) {
		e := newBoxE2E(t, "box_enabled = true\n", nil)
		e.boxCLIAgainst()
		e.caller.Store(dashapi.InitiatorAgent)
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, consent: true, timeout: time.Minute})
		var code exitErr
		if !errors.As(err, &code) || int(code) != launchExitPending {
			t.Fatalf("err = %v, want the held exit status", err)
		}
		if !strings.Contains(out.String(), "held for a person") {
			t.Errorf("output:\n%s", out.String())
		}
		if e.node.created.Load() != 0 {
			t.Error("a held launch made a box")
		}
	})
	t.Run("a sandbox that lacks a duty is refused with its reason", func(t *testing.T) {
		missing := e2eFullDuties
		missing.Upload = false
		e := newBoxE2E(t, "box_enabled = true\n", func(node *boxNode) []boxRowDef {
			weak := e2eRow(node, missing, 200)
			weak.ID, weak.Label = "zz-weak", "Weak Sandbox Co"
			return []boxRowDef{weak}
		})
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, sandbox: "zz-weak", consent: true, timeout: time.Minute})
		if err == nil || !strings.Contains(err.Error(), secassess.BoxRefusalRowIneligible) {
			t.Fatalf("err = %v", err)
		}
		if e.node.created.Load() != 0 {
			t.Error("a box was made on a row that lacks a duty")
		}
	})
}
