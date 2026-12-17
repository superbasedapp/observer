//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The review fixes of lane A3 (the second pass over the live recording): fields
// that look like a password are hidden in the recording, and a box whose
// recorder cannot start is told to the person before the launch, who can then
// run without recording; the run reads "Not recorded: <reason>".

// recFieldsPy is the stand-in agent of TestRecordE2EHiddenFields: it sends a
// password-like field in the query string, in a form body and in a JSON body,
// and a JSON body the recorder's 2 KiB excerpt cuts inside a string. The secret
// values come first, as constants, from the test.
const recFieldsPy = `
import http.client, json, sys, urllib.parse

PORT = int(sys.argv[1])
c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)

def send(method, path, body=None, ctype=None):
    h = {}
    if ctype:
        h["Content-Type"] = ctype
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    r.read()
    print("SENT", method, path.split("?")[0], r.status, flush=True)

send("GET", "/login?user=ann&pwd=%s&sid=%s&otp=%s&credentialId=%s&q=hello" % (PWD, SID, OTP, CRED))
send("POST", "/form", urllib.parse.urlencode({"passwd": PASSWD, "otp": OTP2, "note": "hello form", "user": "ann"}), "application/x-www-form-urlencoded")
send("POST", "/json", json.dumps({"user": "ann", "pwd": JPWD, "sid": JSID, "credentialId": JCRED, "code": JCODE, "note": "hello json"}, separators=(",", ":")), "application/json")
# A body longer than the excerpt: the 2 KiB cut lands inside the "trail" string,
# whose name is not a password-like one, so only the cut itself hides it.
send("POST", "/long", '{"note":"hello long","trail":"' + CUT + "z" * 2100 + '"}', "application/json")
print("FIELDS-DONE", flush=True)
`

// TestRecordE2EHiddenFields shows a password-like query, form and JSON field
// (pwd, passwd, sid, otp, code, credentialId) is hidden in the recording while
// the fields around it are kept, and that a JSON string the 2 KiB limit cut off
// is hidden too.
func TestRecordE2EHiddenFields(t *testing.T) {
	recordE2E(t)
	secrets := map[string]string{
		"PWD": "pwsecret-71f3a9c2", "SID": "sidsecret-55aa31de", "OTP": "otpsecret-482913x", "CRED": "credsecret-9c0d11e4",
		"PASSWD": "passwdsecret-3e8b27a0", "OTP2": "otp2secret-60714b2c",
		"JPWD": "jpwsecret-b1c4d9f2", "JSID": "jsidsecret-0a77c3d8", "JCRED": "jcredsecret-d41e6f90", "JCODE": "jcodesecret-5b2a8e17",
		"CUT": "cutvaluesecret-77e0aa14",
	}
	var head strings.Builder
	for name, v := range secrets {
		fmt.Fprintf(&head, "%s = %q\n", name, v)
	}
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort}})
	cert, key := selfSignedCert(t, b.workspace)
	b.writeWS(t, "app.py", recAppPy, 0o644)
	b.writeWS(t, "fields.py", head.String()+recFieldsPy, 0o644)
	script := startApp(b, cert, key) + fmt.Sprintf("python3 -I fields.py %d\nrc=$?\nkill %%1 2>/dev/null\nexit $rc\n", e2eAppPort)
	out, err := b.runBox(t, script, 60*time.Second)
	if err != nil || !strings.Contains(out, "FIELDS-DONE") {
		holderLog, _ := os.ReadFile(b.logFile)
		t.Fatalf("box failed: %v\n%s\nholder log: %s", err, out, holderLog)
	}
	p, label, data := b.recording(t)
	if !p.Intact() {
		t.Fatalf("the chain does not read clean: %s at line %d", p.Problem, p.ProblemLine)
	}
	for name, v := range secrets {
		if strings.Contains(string(data), v) {
			t.Errorf("the recording holds the value of %s (%s)", name, v)
		}
	}
	byPath := map[string]*secrecord.Request{}
	for _, ex := range p.Exchanges {
		if ex.Req != nil {
			byPath[strings.SplitN(ex.Req.Path, "?", 2)[0]] = ex.Req
		}
	}
	for _, path := range []string{"/login", "/form", "/json", "/long"} {
		if byPath[path] == nil {
			t.Fatalf("no recorded request for %s (have %d exchanges)", path, len(p.Exchanges))
		}
	}
	login := byPath["/login"].Target
	for _, want := range []string{"user=ann", "q=hello", "pwd=[REDACTED]", "sid=[REDACTED]", "otp=[REDACTED]", "credentialId=[REDACTED]"} {
		if !strings.Contains(login, want) {
			t.Errorf("the query reads %q, want it to hold %q", login, want)
		}
	}
	form := byPath["/form"].BodyExcerpt
	for _, want := range []string{"user=ann", "note=hello+form", "passwd=[REDACTED]", "otp=[REDACTED]"} {
		if !strings.Contains(form, want) {
			t.Errorf("the form body reads %q, want it to hold %q", form, want)
		}
	}
	js := byPath["/json"].BodyExcerpt
	for _, want := range []string{`"user":"ann"`, `"note":"hello json"`, `"pwd":"[REDACTED]"`, `"sid":"[REDACTED]"`, `"credentialId":"[REDACTED]"`, `"code":"[REDACTED]"`} {
		if !strings.Contains(js, want) {
			t.Errorf("the JSON body reads %q, want it to hold %q", js, want)
		}
	}
	long := byPath["/long"].BodyExcerpt
	if !strings.Contains(long, `"note":"hello long"`) || !strings.Contains(long, `"trail":"[REDACTED]"`) {
		t.Errorf("the cut JSON body reads %q, want the note kept and the cut string hidden", long)
	}
	t.Logf("query:  %s", login)
	t.Logf("form:   %s", form)
	t.Logf("json:   %s", js)
	t.Logf("long:   %.80s (%d bytes of excerpt kept)", long, len(long))
	t.Logf("label: %s; %d exchanges; none of the %d secret values is in the recording file", label.Text, len(p.Exchanges), len(secrets))
}

// recProbeHost is the dashboard's sandbox prober for the review e2e: the
// availability is what a machine with bubblewrap, claude-code and the proxy-only
// tier reports (nothing here depends on the vendor tool being installed), and
// the recorder question goes to the real holder through the daemon's own
// (*sandboxHolder).ProbeRecording.
type recProbeHost struct {
	*sandboxHolder
	av dashapi.SandboxAvailability
}

// ProbeSandbox answers with the stand-in availability.
func (p recProbeHost) ProbeSandbox(context.Context) dashapi.SandboxAvailability { return p.av }

// recLaunchSeam is the launch manager of the review e2e: it keeps what the
// dashboard asked it to start and starts nothing.
type recLaunchSeam struct {
	dashapi.LaunchManager
	asked []dashapi.FreshLaunchSpec
}

// CreateFresh records the request.
func (m *recLaunchSeam) CreateFresh(spec dashapi.FreshLaunchSpec) (string, error) {
	m.asked = append(m.asked, spec)
	return "FRESH-rec", nil
}

// TestRecordE2EHolderCannotStart is the case where the holder cannot start on
// this machine: the recorder is asked, as the daemon asks it, on a host that
// does not give it the capabilities it needs (a real holder, started in its new
// user and network space with its two capabilities taken from the bounding set).
// The dashboard's plan says "Cannot be recorded here: <reason>" before anything
// starts, a launch without the person's choice is refused with that reason,
// "Run without recording" starts the launch with no recorder, and the run then
// reads "Not recorded: <reason>". A recorder that starts is used all the same.
func TestRecordE2EHolderCannotStart(t *testing.T) {
	recordE2E(t)
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("setpriv (util-linux) is needed to start the real holder without its capabilities")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The observer binary the daemon would start the holder from, replaced by a
	// stand-in that runs the real holder with the two capabilities taken away.
	wrapperDir := t.TempDir()
	wrapper := filepath.Join(wrapperDir, "observer")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec "+setpriv+" --bounding-set=-net_raw,-net_admin --inh-caps=-all --ambient-caps=-all "+exe+" \"$@\"\n"), 0o755); err != nil { //nolint:gosec // G306: a script the test runs
		t.Fatal(err)
	}
	holder := &sandboxHolder{observerBin: wrapper}
	reason := holder.ProbeRecording(context.Background(), []int{3000})
	if reason == nil {
		t.Fatalf("the holder started without its capabilities; this host cannot show a recorder that does not start")
	}
	t.Logf("the real holder's own answer: %v", reason)

	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("OBSERVER_DASHBOARD_ADDR", "")
	root := filepath.Join(home, "app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(home, "observer.db")
	cfgPath := filepath.Join(home, "config.toml")
	cfg := "[observer]\ndb_path = " + strconv.Quote(dbPath) + "\n[guard]\nenabled = true\nmode = \"enforce\"\n\n[security.assessments]\nrecord = true\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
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
	av := dashapi.SandboxAvailability{
		Available: true, Verdict: "available", Backend: "bwrap", Egress: "proxy_only",
		Sources: []dashapi.SandboxSourceAvail{{ID: "live", Available: true}, {ID: "clone-local", Available: true}},
		Tools:   map[string]dashapi.SandboxToolAvail{"claude-code": {Available: true}},
		Backends: []dashapi.SandboxBackendAvail{{
			ID: "bwrap", Label: "Bubblewrap", Location: "local", Available: true, Maturity: "shipped", RecordsLoopback: true,
			Egress:        []string{"internet", "proxy_only", "none", "host"},
			CaptureByTier: map[string]string{"proxy_only": "full (relay)", "internet": "full (gateway-guarded)"},
		}},
	}
	lm := &recLaunchSeam{}
	srv, err := dashboard.New(dashboard.Options{
		DB: database, DBPath: dbPath, ConfigPath: cfgPath, LaunchManager: lm, ProxyPort: 8820,
		SandboxGatewayPort: func(int) int { return 3128 }, SandboxProber: recProbeHost{sandboxHolder: holder, av: av},
		LaunchCaller: func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
			return dashapi.InitiatorHumanDashboard, ""
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	call := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, ts.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "127.0.0.1:8080"
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set(setupApplyConfirmHeader, "tok")
		req.AddCookie(&http.Cookie{Name: setupApplyConfirmCookie, Value: "tok"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	hash := secposture.ProjectRootHash(root)
	launchBody := func(runID string, choice bool) map[string]any {
		return map[string]any{
			"assessment": "pentest_local", "project_root_hash": hash, "run_id": runID, "tool": "claude-code",
			"target": "http://localhost:3000/", "confirm_target": "http://localhost:3000/", "run_without_recording": choice,
		}
	}
	type planOut struct {
		RunID     string `json:"run_id"`
		OK        bool   `json:"ok"`
		Reason    string `json:"reason"`
		Recording *struct {
			Mode   string `json:"mode"`
			Code   string `json:"code"`
			Words  string `json:"words"`
			Choice bool   `json:"choice"`
			Option string `json:"option"`
		} `json:"recording"`
	}
	plan := func() planOut {
		t.Helper()
		code, raw := call(http.MethodGet, "/api/security/assessments/plan?kind=pentest_local&project="+hash+"&target=http://localhost:3000/", nil)
		if code != http.StatusOK {
			t.Fatalf("plan: %d %s", code, raw)
		}
		var p planOut
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("plan: %v (%s)", err, raw)
		}
		return p
	}

	// 1. The plan says so before anything starts, and offers the choice.
	p := plan()
	if !p.OK || p.Recording == nil {
		t.Fatalf("the plan did not offer the launch: %+v", p)
	}
	wantWords := "Cannot be recorded here: The recorder could not start on this machine: " + reason.Error() + "."
	if p.Recording.Words != wantWords || !p.Recording.Choice || p.Recording.Option != "Run without recording" || p.Recording.Code != secrecord.CodeProbeFailed {
		t.Fatalf("the plan's recording block: %+v\nwant words %q", p.Recording, wantWords)
	}
	t.Logf("the dialog says: %s [choice: %s, fix key %s]", p.Recording.Words, p.Recording.Option, p.Recording.Code)

	// 2. A launch that did not get the person's choice is refused, nothing starts.
	code, raw := call(http.MethodPost, "/api/security/assessments/launch", launchBody(secassesssvc.NewRunID(), false))
	var refused map[string]string
	_ = json.Unmarshal(raw, &refused)
	if code != http.StatusConflict || refused["code"] != "record_refused" || refused["record_code"] != secrecord.CodeProbeFailed || len(lm.asked) != 0 {
		t.Fatalf("a launch without the choice: %d %s (started %d)", code, raw, len(lm.asked))
	}
	t.Logf("a launch without the choice: %d %s", code, refused["error"])

	// 3. "Run without recording" starts it with no recorder, and the run says why.
	id := secassesssvc.NewRunID()
	code, raw = call(http.MethodPost, "/api/security/assessments/launch", launchBody(id, true))
	if code != http.StatusOK || len(lm.asked) != 1 {
		t.Fatalf("a launch with the choice: %d %s (started %d)", code, raw, len(lm.asked))
	}
	if lm.asked[0].Record != nil {
		t.Fatalf("the launch carries a recorder: %+v", lm.asked[0].Record)
	}
	run, ok := secassesssvc.Shared(secassesssvc.Path(dbPath)).Get(id)
	if !ok || run.RecordMode != secrecord.ModeUnavailable || run.RecordCode != secrecord.CodeProbeFailed {
		t.Fatalf("the stored run: ok=%v mode=%q code=%q", ok, run.RecordMode, run.RecordCode)
	}
	label := secrecord.LabelFor(run.RecordMode, run.RecordWhy, nil)
	wantRead := "Not recorded: The recorder could not start on this machine: " + reason.Error()
	if label.State != secrecord.LabelNotRecorded || label.Words != wantRead {
		t.Fatalf("the run reads %q (state %s), want %q", label.Words, label.State, wantRead)
	}
	t.Logf("the run reads: %s", label.Words)

	// 4. A recorder that does start is used all the same, whatever was chosen.
	holder.observerBin = exe
	id = secassesssvc.NewRunID()
	code, raw = call(http.MethodPost, "/api/security/assessments/launch", launchBody(id, true))
	if code != http.StatusOK || len(lm.asked) != 2 || lm.asked[1].Record == nil {
		t.Fatalf("a launch with a working recorder: %d %s (started %d, record %+v)", code, raw, len(lm.asked), lm.asked[len(lm.asked)-1].Record)
	}
	t.Logf("with a recorder that starts, the same choice still records (ports %v)", lm.asked[1].Record.Ports)
}
