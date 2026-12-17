//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessaccounts"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
	"github.com/marmutapp/superbased-observer/internal/secassessapinet"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The API access test end-to-end check (lane A5). It drives the real dashboard
// routes as a person does, against a real process:
//
//   - the fixture app (testdata/secassess/apitest/server.py) is started on a
//     loopback port, with three test accounts whose tokens this test makes up;
//   - the two accounts and the admin are saved through the real accounts route,
//     into the 0600 file store of internal/keystore (the fallback a machine with
//     no keychain uses), and the run reaches them only through the real sender;
//   - runs are started through the real plan and launch routes, with the OpenAPI
//     file as YAML and as JSON, without and with the tick for calls that change data;
//   - the refusals, the held start of an agent and the grep for every token over
//     everything the runs wrote come last.
//
// It is opt-in: it needs python3 and runs for a few seconds.
//
//	OBSERVER_SECASSESS_API_E2E=1 go test ./internal/intelligence/dashboard \
//	    -run TestSecurityAssessAPITestE2E -v -count=1
//
// The test uses a throwaway node home and project, never a running daemon's.
const apiE2EEnv = "OBSERVER_SECASSESS_API_E2E"

// apiE2EFixture is the fixture app's folder, from the repository root.
const apiE2EFixture = "testdata/secassess/apitest"

// apiE2ERecords are the record ids the person types: the id of an order of
// account b, and the id of the profile of account b.
var apiE2ERecords = map[string]string{
	"GET /api/v1/orders/{id}": "1002", "GET /api/v1/profiles/{id}": "22", "GET /api/v1/exports/{id}": "5", "GET /api/v1/invoices/{id}": "9",
}

// apiE2EFound are the operations the fixture's flaws are in, and the check each
// is found by.
var apiE2EFound = map[string]struct{ check, cwe string }{
	"GET /api/v1/reports/summary":           {secassessapi.CheckNoLogin, "CWE-306"},
	"GET /api/v1/orders/{id}":               {secassessapi.CheckBOLA, "CWE-639"},
	"GET /api/v1/admin/users":               {secassessapi.CheckBFLA, "CWE-862"},
	"POST /api/v1/admin/users/{id}/disable": {secassessapi.CheckBFLA, "CWE-862"},
}

// apiE2EDecoys are the five operations that look like flaws and are not.
var apiE2EDecoys = []string{"GET /health", "GET /api/v1/products/{id}", "GET /api/v1/me", "GET /api/v1/profiles/{id}", "GET /api/v1/admin/audit"}

// apiE2ENotChecked are two operations the fixture answers in a way no rule may read
// as a refusal or as an admission: the export crashes (500) for account a, and the
// invoice read of account b is answered 401 (its session expired). Each reads "not
// checked" with the reason in words, never clear and never found.
var apiE2ENotChecked = []struct {
	op, code string
	words    []string
}{
	{"GET /api/v1/exports/{id}", "unexpected_status", []string{"The app answered 500, so this was not checked."}},
	{"GET /api/v1/invoices/{id}", "token_refused", []string{"Account b's token was refused (401), so this was not checked.", "Check account b's token."}},
}

const apiE2EChange = "POST /api/v1/admin/users/{id}/disable"

type apiE2E struct {
	t      *testing.T
	h      *relaxHarness
	hold   *llmrtHold
	accts  *secassessaccounts.Store
	keyDir string
	logs   *syncBuf
	base   string
	// tokens by slot ("a", "b", "admin").
	tokens map[string]string
	// seen is every answer body the routes gave, for the token search.
	seen []string
	ctx  context.Context
	// The fixture process: its port and environment, so a rerun check can stop it
	// and start another script on the same address.
	port    int
	fixEnv  []string
	fixCmd  *exec.Cmd
	repoDir string
}

func TestSecurityAssessAPITestE2E(t *testing.T) {
	if os.Getenv(apiE2EEnv) != "1" {
		t.Skip("set " + apiE2EEnv + "=1 to run the API access test end-to-end check (needs python3)")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	e := newAPIE2E(t)
	e.saveAccounts()

	t.Run("flaws and decoys", func(t *testing.T) {
		for _, file := range []string{"openapi.yaml", "openapi.json"} {
			e.t = t
			e.scenario(file, false)
			e.scenario(file, true)
		}
	})
	e.t = t
	t.Run("refusals", func(t *testing.T) { e.t = t; e.refusals() })
	t.Run("one token for two accounts", func(t *testing.T) { e.t = t; e.sameToken() })
	t.Run("a wrong base address", func(t *testing.T) { e.t = t; e.wrongBase() })
	t.Run("an agent's start is held", func(t *testing.T) { e.t = t; e.held() })
	e.t = t
	t.Run("no token anywhere", func(t *testing.T) { e.t = t; e.noToken() })
}

// ---- the machinery ----

func apiE2ERoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, apiE2EFixture, "server.py")); err != nil {
		t.Fatalf("the fixture is not at %s: %v", root, err)
	}
	return root
}

func apiE2EToken(t *testing.T, who string) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "sbo-e2e-" + who + "-" + hex.EncodeToString(b)
}

func apiE2EFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

func newAPIE2E(t *testing.T) *apiE2E {
	t.Helper()
	repo := apiE2ERoot(t)
	h := newRelaxHarness(t, "")
	e := &apiE2E{t: t, h: h, tokens: map[string]string{}, logs: &syncBuf{}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		h.s.llmrtRunners().Wait(10 * time.Second)
	})
	e.ctx = ctx

	// Everything the process says goes into one buffer the search reads.
	oldLog := log.Writer()
	log.SetOutput(e.logs)
	oldSlog := slog.Default()
	lg := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(lg)
	h.s.opts.Logger = lg
	t.Cleanup(func() { log.SetOutput(oldLog); slog.SetDefault(oldSlog) })

	// The project holds the OpenAPI file in every form the test reads, and the two
	// files it refuses.
	for from, to := range map[string]string{
		"spec.yaml": "openapi.yaml", "spec.json": "openapi.json",
		"spec_external_ref.yaml": "external.yaml", "spec_swagger2.yaml": "swagger2.yaml",
	} {
		b, err := os.ReadFile(filepath.Join(repo, apiE2EFixture, from))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(h.root, to)
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// The accounts are kept in the file store of the keychain package, in a folder
	// of their own that nothing else reads.
	e.keyDir = filepath.Join(t.TempDir(), "accounts")
	e.accts = secassessaccounts.NewWith(keystore.NewFileStore(secassessaccounts.KeystoreService, e.keyDir))
	h.s.opts.APITest = e.seam()

	// The fixture app: three accounts, tokens made up here, a free loopback port.
	e.tokens = map[string]string{
		secassessapi.SlotA: apiE2EToken(t, "alice"), secassessapi.SlotB: apiE2EToken(t, "bob"), secassessapi.SlotAdmin: apiE2EToken(t, "admin"),
	}
	port := apiE2EFreePort(t)
	env, _ := json.Marshal(map[string]string{"alice": e.tokens["a"], "bob": e.tokens["b"], "admin": e.tokens["admin"]})
	e.port, e.repoDir = port, filepath.Join(repo, apiE2EFixture)
	e.fixEnv = append(os.Environ(), "OBSERVER_SECASSESS_FIXTURE=1", "OBSERVER_SECASSESS_API_TOKENS="+string(env))
	e.startFixture(filepath.Join(e.repoDir, "server.py"))
	t.Cleanup(e.stopFixture)
	e.base = "http://127.0.0.1:" + strconv.Itoa(port)
	t.Logf("fixture app at %s, accounts kept under %s", e.base, e.keyDir)
	e.hold = newLLMRTHold(t, h)
	return e
}

// startFixture runs a fixture script on the check's port and waits until it
// listens. The script's folder is its working directory.
func (e *apiE2E) startFixture(script string) {
	t := e.t
	t.Helper()
	cmd := exec.Command("python3", filepath.Base(script), "--port", strconv.Itoa(e.port))
	cmd.Dir = filepath.Dir(script)
	cmd.Env = e.fixEnv
	out := &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the fixture: %v", err)
	}
	e.fixCmd = cmd
	waitFor(t, 15*time.Second, "the fixture app to listen", func() (bool, string) {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(e.port), 200*time.Millisecond); err == nil {
			_ = c.Close()
			return true, ""
		}
		return false, out.String()
	})
}

// stopFixture ends the fixture process, if one runs.
func (e *apiE2E) stopFixture() {
	if e.fixCmd != nil && e.fixCmd.Process != nil {
		_ = e.fixCmd.Process.Kill()
		_ = e.fixCmd.Wait()
	}
	e.fixCmd = nil
}

// seam is the dashapi.APITest of the real accounts store and the real sender, the
// same composition cmd/observer/security_assess_apitest_wire.go makes.
func (e *apiE2E) seam() *dashapi.APITest {
	accts := e.accts
	return &dashapi.APITest{
		Ctx: e.ctx,
		NewSender: func(tg dashapi.APITestTarget) (func(context.Context, dashapi.APITestRequest) dashapi.APITestAnswer, func()) {
			s := secassessapinet.New(secassessapi.Base{Origin: tg.Origin, Host: tg.Host, Port: tg.Port}, secassessapinet.Config{
				Timeout: time.Duration(tg.TimeoutSeconds) * time.Second, MaxBody: tg.MaxBodyKiB * 1024,
				Credential: func(slot string) (secassessapinet.Cred, bool) {
					c, ok := accts.Get(tg.Project, slot)
					if !ok {
						return secassessapinet.Cred{}, false
					}
					return secassessapinet.Cred{Header: c.Header, Value: c.Value(), Token: c.Token()}, true
				},
			})
			send := func(ctx context.Context, r dashapi.APITestRequest) dashapi.APITestAnswer {
				a := s.Send(ctx, secassessapi.Request{Account: r.Slot, Method: r.Method, Path: r.Path, Body: r.Body})
				out := dashapi.APITestAnswer{Status: a.Status, Body: a.Body, BodyBytes: a.BodyBytes, Truncated: a.Truncated, MS: a.MS, Failure: a.Failure}
				for _, h := range a.ReqHeaders {
					out.ReqHeaders = append(out.ReqHeaders, dashapi.APITestHeader{N: h.N, V: h.V})
				}
				for _, h := range a.Headers {
					out.Headers = append(out.Headers, dashapi.APITestHeader{N: h.N, V: h.V})
				}
				return out
			}
			return send, s.Close
		},
		Accounts: func(project string) map[string]dashapi.APITestAccount {
			out := map[string]dashapi.APITestAccount{}
			for slot, a := range accts.Describe(project) {
				out[slot] = dashapi.APITestAccount{Label: a.Label, Kind: a.Kind, Header: a.Header}
			}
			return out
		},
		SameToken: func(project string) bool {
			return accts.SameToken(project, secassessapi.SlotA, secassessapi.SlotB)
		},
		AccountProblem: secassessaccounts.Problem,
		SaveAccount: func(project, slot string, a dashapi.APITestNewAccount) error {
			return accts.Save(project, slot, a.Label, a.Kind, a.Header, a.Token)
		},
		ClearAccount: accts.Clear,
		Backend:      accts.Backend,
	}
}

// do sends one request through the whole handler as a person at the dashboard.
func (e *apiE2E) do(method, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	e.hold.caller = "human_dashboard"
	req := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, rd)
	if method != http.MethodGet {
		req = armLocalWrite(req)
	}
	rec := httptest.NewRecorder()
	e.hold.handler.ServeHTTP(rec, req)
	e.seen = append(e.seen, rec.Body.String())
	return rec
}

func (e *apiE2E) planURL(file, base string, tick bool) string {
	recs, _ := json.Marshal(apiE2ERecords)
	q := url.Values{"kind": {"api_access_test"}, "project": {e.h.hash}, "file": {file}, "base": {base}, "records": {string(recs)}}
	if tick {
		q.Set("tick", "1")
	}
	return "/api/security/assessments/plan?" + q.Encode()
}

func (e *apiE2E) plan(file, base string, tick bool) securityAssessPlanJS {
	e.t.Helper()
	rec := e.do(http.MethodGet, e.planURL(file, base, tick), nil)
	var p securityAssessPlanJS
	if rec.Code != http.StatusOK {
		e.t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		e.t.Fatalf("plan: %v", err)
	}
	return p
}

func (e *apiE2E) launchBody(id, file, base string, tick bool) map[string]any {
	return map[string]any{
		"assessment": "api_access_test", "project_root_hash": e.h.hash, "run_id": id,
		"apitest": map[string]any{"spec": file, "base": base, "tick": tick, "records": apiE2ERecords},
	}
}

// saveAccounts keeps two accounts and an admin through the real accounts route:
// a bearer token, an API key in a header, and a bearer token.
func (e *apiE2E) saveAccounts() {
	t := e.t
	t.Helper()
	rows := []struct{ slot, label, kind, header string }{
		{"a", "alice", "bearer", ""}, {"b", "bob", "header", "X-Api-Key"}, {"admin", "admin", "bearer", ""},
	}
	for _, r := range rows {
		body := map[string]any{"project": e.h.hash, "slot": r.slot, "label": r.label, "kind": r.kind, "header": r.header, "token": e.tokens[r.slot]}
		rec := e.do(http.MethodPut, "/api/security/assessments/apitest-accounts", body)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"saved"`) {
			t.Fatalf("save %s: %d %s", r.slot, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), e.tokens[r.slot]) {
			t.Fatalf("the answer of the save route holds the token of %s", r.slot)
		}
	}
	// What the plan shows of the accounts: label, kind and header, never a token.
	p := e.plan("openapi.yaml", e.base, false)
	if p.APITest == nil || len(p.APITest.Accounts) != 3 {
		t.Fatalf("plan accounts: %+v", p.APITest)
	}
	for _, a := range p.APITest.Accounts {
		if !a.Saved || a.Label == "" {
			t.Errorf("account %s is not shown as saved: %+v", a.Slot, a)
		}
		// The seam is the owner-only file store, so no account claims a keychain.
		if a.Home != secassessapi.HomeFile {
			t.Errorf("account %s home = %q, want %q", a.Slot, a.Home, secassessapi.HomeFile)
		}
	}
	if p.APITest.TokenHome != secassessapi.HomeFile {
		t.Errorf("the plan says a new token goes to %q, want %q", p.APITest.TokenHome, secassessapi.HomeFile)
	}
	// The keychain file store holds the three records and each is owner-only.
	n := 0
	_ = filepath.WalkDir(e.keyDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
			if fi, _ := d.Info(); fi != nil && fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is readable by others (%v)", p, fi.Mode().Perm())
			}
		}
		return nil
	})
	if n != 3 {
		t.Errorf("the keychain file store holds %d records, want 3", n)
	}
	t.Logf("saved 3 accounts (alice, bob, admin) through PUT /api/security/assessments/apitest-accounts; %d owner-only files under %s", n, e.keyDir)
}

// start launches a run through the real route as a person and waits for it.
func (e *apiE2E) start(file, base string, tick bool) (string, apitestResultsJS, securityAssessModelJS) {
	t := e.t
	t.Helper()
	id := secassesssvc.NewRunID()
	rec := e.do(http.MethodPost, "/api/security/assessments/launch", e.launchBody(id, file, base, tick))
	if rec.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", rec.Code, rec.Body)
	}
	if !e.h.s.llmrtRunners().Wait(60 * time.Second) {
		t.Fatal("the job did not finish")
	}
	return id, e.results(id), e.model(id)
}

func (e *apiE2E) results(id string) apitestResultsJS {
	e.t.Helper()
	rec := e.do(http.MethodGet, "/api/security/assessments/apitest-results?run="+id, nil)
	var out apitestResultsJS
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || !out.Ready {
		e.t.Fatalf("results of %s: %d %s", id, rec.Code, rec.Body)
	}
	return out
}

func (e *apiE2E) model(id string) securityAssessModelJS {
	e.t.Helper()
	rec := e.do(http.MethodGet, "/api/security/assessments/model?run="+id, nil)
	var out securityAssessModelJS
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		e.t.Fatalf("model of %s: %d %s", id, rec.Code, rec.Body)
	}
	return out
}

// ---- case 1 and 2: flaws found, decoys left alone, the tick ----

func (e *apiE2E) scenario(file string, tick bool) {
	t := e.t
	t.Helper()
	name := file + map[bool]string{false: " without the tick", true: " with the tick"}[tick]
	p := e.plan(file, e.base, tick)
	if !p.OK || p.APITest == nil || !p.APITest.Available || p.APITest.Estimate == 0 {
		t.Fatalf("%s: plan %+v", name, p)
	}
	id, res, model := e.start(file, e.base, tick)

	found := map[string]secassessapi.Result{}
	var skipped *secassessapi.Result
	for i, r := range res.Results {
		if r.State == secassessapi.StateFound {
			found[r.Op] = r
		}
		if r.Op == apiE2EChange && r.State == secassessapi.StateSkipped {
			skipped = &res.Results[i]
		}
	}
	want := []string{}
	for op := range apiE2EFound {
		if op == apiE2EChange && !tick {
			continue
		}
		want = append(want, op)
	}
	var got []string
	for op := range found {
		got = append(got, op)
	}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%s: found %v, want %v", name, got, want)
	}
	for op, w := range apiE2EFound {
		if r, ok := found[op]; ok && r.Check != w.check {
			t.Errorf("%s: %s was found by %s, want %s", name, op, r.Check, w.check)
		}
	}
	decoyStates := []string{}
	notFlagged := 0
	for _, d := range apiE2EDecoys {
		if _, bad := found[d]; bad {
			t.Errorf("%s: the decoy %s was reported", name, d)
		} else {
			notFlagged++
		}
		var st []string
		for _, r := range res.Results {
			if r.Op == d && r.State != secassessapi.StateNotApplicable {
				st = append(st, r.Check+"="+r.State)
			}
		}
		decoyStates = append(decoyStates, d+" ["+strings.Join(st, " ")+"]")
	}
	// Two decoys are refused with a 403 by an account that was shown to work: those read clear.
	for _, c := range []struct{ op, check string }{{"GET /api/v1/profiles/{id}", secassessapi.CheckBOLA}, {"GET /api/v1/admin/audit", secassessapi.CheckBFLA}} {
		for _, r := range res.Results {
			if r.Op == c.op && r.Check == c.check && r.State != secassessapi.StateClear {
				t.Errorf("%s: %s %s read %s (%s), want clear", name, c.op, c.check, r.State, r.Words)
			}
		}
	}
	t.Logf("%s: %d of %d decoys not flagged: %s", name, notFlagged, len(apiE2EDecoys), strings.Join(decoyStates, "; "))
	for _, nc := range apiE2ENotChecked {
		var bola *secassessapi.Result
		for i, r := range res.Results {
			if r.Op == nc.op && r.Check == secassessapi.CheckBOLA {
				bola = &res.Results[i]
			}
			if r.Op == nc.op && (r.State == secassessapi.StateFound || r.Finding != "") {
				t.Errorf("%s: %s was reported as found: %+v", name, nc.op, r)
			}
		}
		switch {
		case bola == nil:
			t.Errorf("%s: no record-ownership result for %s", name, nc.op)
		case bola.State != secassessapi.StateNotChecked || bola.Code != nc.code:
			t.Errorf("%s: %s read %s (%s), want not_checked %s: %s", name, nc.op, bola.State, bola.Code, nc.code, bola.Words)
		default:
			for _, w := range nc.words {
				if !strings.Contains(bola.Words, w) {
					t.Errorf("%s: %s says %q, want it to say %q", name, nc.op, bola.Words, w)
				}
			}
			t.Logf("%s: %s -> not_checked (%s): %s", name, nc.op, bola.Code, bola.Words)
		}
	}
	switch {
	case tick && skipped != nil:
		t.Errorf("%s: the change call is still skipped: %+v", name, skipped)
	case !tick && (skipped == nil || skipped.Words != "skipped: data-changing call, needs the tick" || skipped.Check != secassessapi.CheckAll):
		t.Errorf("%s: the change call without the tick = %+v", name, skipped)
	}

	// The run was made by Observer: the model answer says so with one closed value, and the reading and the
	// coverage line speak in Observer's words, never an agent's.
	if model.Maker != secassess.MakerObserver {
		t.Errorf("%s: the model answer says the run was made by %q, want %q", name, model.Maker, secassess.MakerObserver)
	}
	if strings.Contains(strings.ToLower(model.Reading+" "+model.CoverageLine), "agent") || !strings.HasPrefix(model.CoverageLine, "Covered by this run") {
		t.Errorf("%s: reading %q, coverage line %q", name, model.Reading, model.CoverageLine)
	}
	// The findings the validator kept, with their CWE, and the request pair each rests on.
	pt := model.Record.Result.PT
	if pt == nil || len(pt.Findings) != len(want) {
		t.Fatalf("%s: the checked file holds %+v, want %d findings", name, pt, len(want))
	}
	for _, f := range pt.Findings {
		w, ok := apiE2EFound[f.Route]
		if !ok {
			t.Errorf("%s: a finding for %q", name, f.Route)
			continue
		}
		if len(f.CWE) == 0 || f.CWE[0] != w.cwe {
			t.Errorf("%s: %s has CWE %v, want %s", name, f.Route, f.CWE, w.cwe)
		}
		if f.EvidenceState != secassess.EvidenceLogged {
			t.Errorf("%s: %s evidence %s (%s)", name, f.Route, f.EvidenceState, f.EvidenceReason)
		}
	}
	// The request log: a pair (attack and control) for every finding, no data-changing
	// call without the tick, and every credential header hidden.
	data, err := os.ReadFile(filepath.Join(e.h.root, filepath.FromSlash(secassess.ResultPaths(id).ProbeLog)))
	if err != nil {
		t.Fatalf("%s: the request log: %v", name, err)
	}
	log := secassess.ParseProbeLog(data)
	post := 0
	for _, r := range log.Records {
		if r.Method == http.MethodPost {
			post++
		}
		for _, hd := range r.ReqHeaders {
			if (strings.EqualFold(hd.N, "authorization") || strings.EqualFold(hd.N, "x-api-key")) && !strings.Contains(hd.V, "[REDACTED]") {
				t.Errorf("%s: request %s carries a credential header value %q", name, r.ID, hd.V)
			}
		}
	}
	if tick == (post == 0) {
		t.Errorf("%s: %d POST requests in the log (tick %v)", name, post, tick)
	}
	for op, r := range found {
		if len(r.Probes) < 2 {
			t.Errorf("%s: %s rests on %d requests, want an attack and a control", name, op, len(r.Probes))
		}
	}
	// The run row.
	row := e.h.runRow(id)
	if row.API == nil || row.API.Found != len(want) || row.Runner == nil || row.Runner.Phase != string(secassess.RunnerEnded) {
		t.Errorf("%s: the run row = %+v / %+v", name, row.API, row.Runner)
	}
	var tokenWords string
	if row.API != nil && len(row.API.Accounts) > 0 {
		tokenWords = row.API.Accounts[0].Token
	}
	if res.TokenHome != secassessapi.HomeFile {
		t.Errorf("%s: the results route says the tokens were kept in %q, want %q", name, res.TokenHome, secassessapi.HomeFile)
	}
	if tokenWords != secassessapi.HomeWords(secassessapi.HomeFile) {
		t.Errorf("%s: the run record says %q about the token, want %q", name, tokenWords, secassessapi.HomeWords(secassessapi.HomeFile))
	}
	t.Logf("%s: run %s, %d requests sent, %d checks; found %v; change call: %s", name, id, res.Sent, len(res.Results), got, apiE2ESkipWords(skipped))
}

func apiE2ESkipWords(r *secassessapi.Result) string {
	if r == nil {
		return "sent"
	}
	return r.Words
}

// ---- one token held by two accounts ----

// sameToken saves account a's token as account b too: the plan and the start
// refuse in plain words and name the accounts, nothing is started, and the plan
// reads again once account b has a token of its own.
func (e *apiE2E) sameToken() {
	t := e.t
	t.Helper()
	save := func(token string) {
		body := map[string]any{"project": e.h.hash, "slot": "b", "label": "bob", "kind": "header", "header": "X-Api-Key", "token": token}
		if rec := e.do(http.MethodPut, "/api/security/assessments/apitest-accounts", body); rec.Code != http.StatusOK {
			t.Fatalf("save account b: %d %s", rec.Code, rec.Body)
		}
	}
	before := len(e.h.runs.All())
	save(e.tokens["a"])
	defer save(e.tokens["b"])
	p := e.plan("openapi.yaml", e.base, false)
	if p.OK || p.Code != secassessapi.CodeSameToken || p.APITest == nil || p.APITest.AccountsRefusal == nil || p.APITest.AccountsRefusal.Code != secassessapi.CodeSameToken {
		t.Fatalf("the plan with one token for a and b: ok=%v code=%q block=%+v", p.OK, p.Code, p.APITest)
	}
	rec := e.do(http.MethodPost, "/api/security/assessments/launch", e.launchBody(secassesssvc.NewRunID(), "openapi.yaml", e.base, false))
	var out struct{ Code, Error string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusConflict || out.Code != secassessapi.CodeSameToken {
		t.Errorf("the start with one token for a and b = %d %s, want 409 %s", rec.Code, rec.Body, secassessapi.CodeSameToken)
	}
	if after := len(e.h.runs.All()); after != before {
		t.Errorf("a refused start left %d new runs", after-before)
	}
	for _, w := range []string{p.Reason, p.APITest.AccountsRefusal.Words} {
		if strings.Contains(w, e.tokens["a"]) || !strings.Contains(w, "Accounts a and b hold the same token") {
			t.Errorf("the refusal words are %q", w)
		}
	}
	t.Logf("one token for accounts a and b -> %s: %q; start refused 409, no run left", p.Code, p.Reason)
	save(e.tokens["b"])
	if p := e.plan("openapi.yaml", e.base, false); !p.OK {
		t.Errorf("the plan with a token of its own for each account: ok=%v code=%q %s", p.OK, p.Code, p.Reason)
	}
}

// ---- a base address that answers 404 to every path ----

// wrongBase starts a test at the right app with a prefix the app does not have:
// every answer is a 404, so no check reads as clear or as found, and each says the
// base address is probably wrong.
func (e *apiE2E) wrongBase() {
	t := e.t
	t.Helper()
	base := e.base + "/wrong"
	if p := e.plan("openapi.yaml", base, false); !p.OK {
		t.Fatalf("the plan for %s: %+v", base, p)
	}
	_, res, _ := e.start("openapi.yaml", base, false)
	n := 0
	for _, r := range res.Results {
		switch r.State {
		case secassessapi.StateFound, secassessapi.StateClear:
			t.Errorf("%s %s read %s on a base that answers 404 to everything: %s", r.Op, r.Check, r.State, r.Words)
		case secassessapi.StateNotChecked:
			n++
			if r.Code != secassessapi.ResWrongBase || !strings.Contains(r.Words, "the base address is probably wrong") || !strings.Contains(r.Words, "/api/v1") {
				t.Errorf("%s %s: code %s, words %q", r.Op, r.Check, r.Code, r.Words)
			}
		}
	}
	if n == 0 {
		t.Fatal("no check said the base address is probably wrong")
	}
	t.Logf("a wrong base (%s): %d checks read not_checked (%s): %s", base, n, secassessapi.ResWrongBase, secassessapi.WrongBaseWords)
}

// ---- case 3: refusals in plain words ----

func (e *apiE2E) refusals() {
	t := e.t
	t.Helper()
	before := len(e.h.runs.All())
	cases := []struct{ name, file, base, code string }{
		{"a base that is not on this machine", "openapi.yaml", "http://example.com:8080", secassessapi.CodeNotLoopback},
		{"a private network address", "openapi.yaml", "http://192.168.1.20:8080", secassessapi.CodeNotLoopback},
		{"a loopback address with no port", "openapi.yaml", "http://127.0.0.1", secassessapi.CodeBaseNoPort},
		{"a swagger 2.0 file", "swagger2.yaml", e.base, secassessapi.CodeSwagger2},
		{"a file with an external $ref", "external.yaml", e.base, secassessapi.CodeExternalRef},
	}
	for _, c := range cases {
		p := e.plan(c.file, c.base, false)
		var code, words string
		switch {
		case p.APITest != nil && p.APITest.BaseRefusal != nil:
			code, words = p.APITest.BaseRefusal.Code, p.APITest.BaseRefusal.Words
		case p.APITest != nil && p.APITest.FileRefusal != nil:
			code, words = p.APITest.FileRefusal.Code, p.APITest.FileRefusal.Words
		}
		if p.OK || code != c.code || words == "" {
			t.Errorf("%s: plan ok=%v code=%q words=%q, want code %q", c.name, p.OK, code, words, c.code)
		}
		rec := e.do(http.MethodPost, "/api/security/assessments/launch", e.launchBody(secassesssvc.NewRunID(), c.file, c.base, false))
		var out struct{ Code, Error string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code < 400 || out.Code != c.code {
			t.Errorf("%s: launch = %d %s, want a refusal with code %q", c.name, rec.Code, rec.Body, c.code)
		}
		low := strings.ToLower(words)
		if strings.Contains(low, "verified") || strings.Contains(low, "confirmed") {
			t.Errorf("%s: the reason uses a banned word: %q", c.name, words)
		}
		t.Logf("%s -> %s: %q", c.name, c.code, words)
	}
	if after := len(e.h.runs.All()); after != before {
		t.Errorf("a refused start left %d new runs", after-before)
	}
}

// ---- case 5: an agent's start is held ----

func (e *apiE2E) held() {
	t := e.t
	t.Helper()
	l := e.hold
	before := len(e.h.runs.All())
	id := secassesssvc.NewRunID()
	rec, card := l.post(e.launchBody(id, "openapi.yaml", e.base, false))
	e.seen = append(e.seen, rec.Body.String())
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusAccepted || resp["code"] != dashapi.PendingCodeConfirmRequired || card.ID == "" {
		t.Fatalf("an agent's start = %d %s, want 202 confirm_required", rec.Code, rec.Body)
	}
	if len(e.h.runs.All()) != before {
		t.Fatal("the held start recorded a run")
	}
	all := card.What
	for _, d := range card.Details {
		all += "\n" + d.Label + ": " + d.Value
	}
	for slot, tok := range e.tokens {
		if strings.Contains(all, tok) {
			t.Errorf("the held card holds the token of %s", slot)
		}
	}
	if !strings.Contains(card.What, "API access test") || !strings.Contains(all, "127.0.0.1") {
		t.Errorf("the held card does not say what will run: %s", all)
	}
	e.seen = append(e.seen, all)
	if r := l.confirm(card.ID, dashapi.InitiatorAgent); r.Code != http.StatusForbidden {
		t.Fatalf("an agent's confirm = %d %s, want 403", r.Code, r.Body)
	}
	if len(e.h.runs.All()) != before {
		t.Fatal("an agent's confirm started the run")
	}
	// A person's confirm starts it.
	r := l.confirm(card.ID, "human_dashboard")
	e.seen = append(e.seen, r.Body.String())
	if r.Code != http.StatusOK {
		t.Fatalf("a person's confirm = %d %s", r.Code, r.Body)
	}
	if !e.h.s.llmrtRunners().Wait(60 * time.Second) {
		t.Fatal("the confirmed job did not finish")
	}
	run, ok := e.h.runs.Get(id)
	if !ok || run.Kind != string(secassess.APIAccessTest) || run.Runner == nil || run.Runner.Phase != string(secassess.RunnerEnded) {
		t.Fatalf("the confirmed run: %+v (found %v)", run, ok)
	}
	t.Logf("agent start: 202 confirm_required (card %q); agent confirm: 403; person's confirm: 200, run %s ended", card.What, id)
}

// ---- case 4: no token anywhere ----

func (e *apiE2E) noToken() {
	t := e.t
	t.Helper()
	// Exports and reports of every run, as a person reads them.
	for _, run := range e.h.runs.All() {
		for _, f := range []string{"json", "md"} {
			e.do(http.MethodGet, "/api/security/assessments/export?run="+run.ID+"&format="+f, nil)
		}
		e.do(http.MethodGet, "/api/security/assessments/report?run="+run.ID, nil)
		e.do(http.MethodGet, "/api/security/assessments?run="+run.ID, nil)
	}
	e.do(http.MethodGet, "/api/security/assessments", nil)

	needles := map[string][]string{}
	for slot, tok := range e.tokens {
		needles[slot] = []string{tok, base64.StdEncoding.EncodeToString([]byte(tok)), url.QueryEscape(tok), hex.EncodeToString([]byte(tok))}
	}
	scan := func(where string, data []byte) {
		for slot, ns := range needles {
			for _, n := range ns {
				if bytes.Contains(data, []byte(n)) {
					t.Errorf("the token of %q (as %.12s...) is in %s", slot, n, where)
				}
			}
		}
	}
	walked := 0
	for _, root := range []string{e.h.root, filepath.Dir(e.h.s.opts.DBPath)} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return nil
			}
			walked++
			scan(p, b)
			return nil
		})
	}
	for i, s := range e.seen {
		scan("an answer of a route ("+strconv.Itoa(i)+")", []byte(s))
	}
	scan("the captured log", []byte(e.logs.String()))

	// The same search finds the token where it is meant to be: the keychain's file
	// store. A search that finds nothing anywhere would prove nothing.
	inStore := map[string]bool{}
	_ = filepath.WalkDir(e.keyDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for slot, tok := range e.tokens {
			if bytes.Contains(b, []byte(tok)) {
				inStore[slot] = true
			}
		}
		return nil
	})
	if len(inStore) != 3 {
		t.Errorf("the search finds the tokens of %d accounts in the keychain file store, want 3", len(inStore))
	}
	t.Logf("searched %d files (project folder and node data folder), %d route answers (%d bytes of log): no token in any; found in the keychain file store only: %d of 3", walked, len(e.seen), len(e.logs.String()), len(inStore))
}
