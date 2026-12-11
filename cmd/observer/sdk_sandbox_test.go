//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdkTestSecret is the node key the fake connection holds: no answer may
// carry it.
const sdkTestSecret = "node_key_feedfacefeedface" //nolint:gosec // G101: a test value

// sdkTestTarget is the node every test's boxes are built on.
var sdkTestTarget = sdkTarget{Backend: sandboxremote.VendorSandHold, Endpoint: "https://node.example.com", Name: "SandHold", Region: sandboxremote.RegionSandHoldNode}

// sdkFakeClient is the in-memory vendor with the timeout API.
type sdkFakeClient struct {
	*fakeBoxClient
	extendErr error
	extended  []int
	// exec answers a run: stdout, stderr written to the spec's Stderr, the
	// exit code; nil is "hello" and 0.
	exec func(spec sandboxremote.ExecSpec) (string, string, int)
	// gate, when set, holds every create until it is closed or the
	// create's context ends; entered is told each time one waits.
	gate    chan struct{}
	entered chan struct{}
	// deleteErr fails every delete with it.
	deleteErr atomic.Pointer[error]
	// deleteHang holds every delete until its context ends; deleting and
	// deletingMax count the deletes held at once.
	deleteHang  atomic.Bool
	deleting    atomic.Int64
	deletingMax atomic.Int64
	// rechecked is the host list each box was handed to read its network
	// against (sandboxremote.NetworkRechecker); wider makes that read find
	// more, so the extension ends the box (ErrNetworkWider).
	rechecked map[string][]string
	wider     atomic.Bool
}

// RecheckNetwork notes the host list the box's network is read against.
func (c *sdkFakeClient) RecheckNetwork(id string, hosts []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rechecked == nil {
		c.rechecked = map[string][]string{}
	}
	c.rechecked[id] = append([]string(nil), hosts...)
}

func (c *sdkFakeClient) Create(ctx context.Context, spec sandboxremote.BoxSpec) (sandboxremote.BoxInfo, error) {
	if c.gate != nil {
		if c.entered != nil {
			c.entered <- struct{}{}
		}
		select {
		case <-c.gate:
		case <-ctx.Done():
			return sandboxremote.BoxInfo{}, ctx.Err()
		}
	}
	return c.fakeBoxClient.Create(ctx, spec)
}

func (c *sdkFakeClient) Delete(ctx context.Context, id string) error {
	if c.deleteHang.Load() {
		c.record("delete")
		n := c.deleting.Add(1)
		defer c.deleting.Add(-1)
		for {
			m := c.deletingMax.Load()
			if n <= m || c.deletingMax.CompareAndSwap(m, n) {
				break
			}
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if err := c.deleteErr.Load(); err != nil {
		c.record("delete")
		return *err
	}
	return c.fakeBoxClient.Delete(ctx, id)
}

func (c *sdkFakeClient) Extend(_ context.Context, id string, seconds int) (time.Time, error) {
	c.record("extend")
	if c.extendErr != nil {
		return time.Time{}, c.extendErr
	}
	c.mu.Lock()
	_, listed := c.rechecked[id]
	if b := c.boxes[id]; listed && b != nil && c.wider.Load() {
		// As the wire client does: the box is deleted and the extension
		// refused.
		b.deleted = true
		c.mu.Unlock()
		return time.Time{}, fmt.Errorf("%w (%w): the sandbox can reach every host; the sandbox was ended", sandboxremote.ErrRefused, sandboxremote.ErrNetworkWider)
	}
	c.mu.Unlock()
	if _, err := c.box(id); err != nil {
		return time.Time{}, err
	}
	c.mu.Lock()
	c.extended = append(c.extended, seconds)
	c.mu.Unlock()
	// The node does not say the deadline: the planned one stands.
	return time.Time{}, nil
}

// sdkTestEnv is a facility over a temp observer dir and a fake node.
type sdkTestEnv struct {
	t      *testing.T
	s      *sdkSandbox
	client *sdkFakeClient
	dir    string
	cfg    config.Config
	on     bool
	floors sandboxselect.Floors
	mux    *http.ServeMux
	// connects counts the connections opened (a node call needs one).
	connects atomic.Int64
}

func newSDKTestEnv(t *testing.T) *sdkTestEnv {
	t.Helper()
	e := &sdkTestEnv{t: t, dir: t.TempDir(), cfg: config.Default(), on: true, floors: sandboxselect.Floors{AllowRemote: true}}
	// App boxes follow the machine's sandbox switch, as terminals do.
	e.cfg.Terminal.Sandbox.Enabled = true
	e.client = &sdkFakeClient{fakeBoxClient: newFakeBoxClient()}
	e.client.execs = func(_ *fakeBox, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		out, errOut, code := "hello\n", "", 0
		if e.client.exec != nil {
			out, errOut, code = e.client.exec(spec)
		}
		if errOut != "" && spec.Stderr != nil {
			_, _ = io.WriteString(spec.Stderr, errOut)
		}
		return newFakeProcess(out, code), nil
	}
	e.s = newSDKSandbox("", e.dir, nil)
	e.s.pid = 4242
	e.s.load = func() (config.Config, bool) { return e.cfg, e.on }
	e.s.floors = func() sandboxselect.Floors { return e.floors }
	e.s.connect = func(tg sdkTarget) (sdkConn, error) {
		e.connects.Add(1)
		v, _ := sandboxremote.VendorFor(tg.Backend)
		return sdkConn{sdkTarget: tg, vendor: v, client: e.client, secrets: []string{sdkTestSecret}}, nil
	}
	saveResolve := sdkResolve
	sdkResolve = func(config.Config) (sdkTarget, *sdksandbox.Refusal) { return sdkTestTarget, nil }
	t.Cleanup(func() { sdkResolve = saveResolve })
	t.Cleanup(func() { e.s.bg.Wait() })
	e.mux = http.NewServeMux()
	for _, r := range e.s.appRoutes() {
		e.mux.Handle(r.Pattern, r.Handler)
	}
	return e
}

// mint mints a token for name with profiles, consenting on the test node.
func (e *sdkTestEnv) mint(name string, profiles ...string) (string, sdkapptoken.App) {
	e.t.Helper()
	tg := sdkTestTarget
	tok, app, err := sdkMint(e.dir, sdkapptoken.MintRequest{Name: name, Profiles: profiles, By: sdkapptoken.MintedByCLI}, &tg, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return tok, app
}

// do sends an app request with tok and returns the status and the body.
func (e *sdkTestEnv) do(method, path, tok string, body any) (int, map[string]any) {
	e.t.Helper()
	rec := e.raw(method, path, tok, body, nil)
	out := map[string]any{}
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), sdkTestSecret) {
		e.t.Fatalf("%s %s: the node key is in the answer", method, path)
	}
	return rec.Code, out
}

// raw sends a request with extra headers.
func (e *sdkTestEnv) raw(method, path, tok string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

// createBox creates a box and returns its id.
func (e *sdkTestEnv) createBox(tok string, body map[string]any) string {
	e.t.Helper()
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, body)
	if code != http.StatusCreated {
		e.t.Fatalf("create: %d %v", code, out)
	}
	return out["box"].(map[string]any)["id"].(string)
}

// apps reads the app store.
func (e *sdkTestEnv) apps() sdkAppsFile {
	e.t.Helper()
	f, err := sdkReadApps(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

func wantRefusal(t *testing.T, what string, code int, out map[string]any, status int, errCode string) {
	t.Helper()
	if code != status || out["error"] != errCode {
		t.Fatalf("%s: got %d %v, want %d %s", what, code, out, status, errCode)
	}
	if m, _ := out["message"].(string); m == "" {
		t.Fatalf("%s: no message", what)
	}
}

// TestSDKSandboxGates: off, no token, a bad token, a revoked token, a
// browser and a token in the URL are refused before any node call.
func TestSDKSandboxGates(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("gates")

	e.on = false
	code, out := e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	wantRefusal(t, "off", code, out, 404, sdksandbox.CodeSandboxOff)
	e.on = true

	code, out = e.do("GET", "/api/sdk/sandbox/status", "", nil)
	if code != 401 {
		t.Errorf("no token: %d %v", code, out)
	}
	code, out = e.do("GET", "/api/sdk/sandbox/status", "sbat1_"+strings.Repeat("0", 48), nil)
	if code != 401 {
		t.Errorf("unknown token: %d %v", code, out)
	}

	rec := e.raw("GET", "/api/sdk/sandbox/status", tok, nil, map[string]string{"Origin": "http://127.0.0.1:8820"})
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), sdksandbox.CodeBrowserRefused) {
		t.Errorf("browser: %d %s", rec.Code, rec.Body.String())
	}
	rec = e.raw("GET", "/api/sdk/sandbox/status", tok, nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if rec.Code != 403 {
		t.Errorf("browser fetch marks: %d", rec.Code)
	}
	rec = e.raw("GET", "/api/sdk/sandbox/status?token="+tok, tok, nil, nil)
	if rec.Code != 400 || strings.Contains(rec.Body.String(), tok) {
		t.Errorf("token in URL: %d %s", rec.Code, rec.Body.String())
	}

	if err := sdkRevoke(e.dir, app.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	code, out = e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	if code != 401 && code != 403 {
		t.Errorf("revoked: %d %v", code, out)
	}
	if e.connects.Load() != 0 || len(e.client.calls) != 0 {
		t.Errorf("a refused request reached the node: %d connects, %v", e.connects.Load(), e.client.calls)
	}
}

// TestSDKSandboxStatus is the contract's status case.
func TestSDKSandboxStatus(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("status-app")
	code, out := e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	if out["app_id"] != app.ID || out["name"] != "status-app" || out["status"] != "active" || out["backend"] != sandboxremote.VendorSandHold {
		t.Errorf("status: %v", out)
	}
	life := out["lifetime"].(map[string]any)
	if life["default_seconds"] != float64(900) || life["max_seconds"] != float64(86400) {
		t.Errorf("lifetime: %v", life)
	}
	if out["api_version"] != float64(sdksandbox.APIVersion) {
		t.Errorf("api_version: %v", out["api_version"])
	}
	if e.connects.Load() != 0 {
		t.Errorf("status called the node")
	}
}

// TestSDKSandboxNoBackend and consent: a backend that cannot be resolved
// is no_backend, and a node the person did not agree to is
// consent_required, both before the node is called.
func TestSDKSandboxNoBackendAndConsent(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("consent-app")

	sdkResolve = func(config.Config) (sdkTarget, *sdksandbox.Refusal) {
		return sdkTarget{}, sdksandbox.Refuse(503, sdksandbox.CodeNoBackend, "No sandbox backend that can hold app boxes is on.")
	}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "no backend", code, out, 503, sdksandbox.CodeNoBackend)

	other := sdkTarget{Backend: sandboxremote.VendorSandHold, Endpoint: "https://other.example.com", Name: "SandHold"}
	sdkResolve = func(config.Config) (sdkTarget, *sdksandbox.Refusal) { return other, nil }
	code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "another node", code, out, 409, sdksandbox.CodeConsentRequired)
	if !strings.Contains(out["message"].(string), app.ID) {
		t.Errorf("the consent refusal does not say how: %v", out["message"])
	}
	if e.connects.Load() != 0 {
		t.Errorf("a refused create reached the node")
	}
	if err := sdkRecordConsent(e.dir, app.ID, other, sdkapptoken.MintedByCLI, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.createBox(tok, map[string]any{})
}

// TestSDKSandboxBoxLifecycle: create with every option, the files, the
// runs (whole and streamed), the read, the delete, and the run list.
func TestSDKSandboxBoxLifecycle(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("life", "python", sdkapptoken.DefaultProfileKey)

	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"profile": "gpu"})
	wantRefusal(t, "profile not allowed", code, out, 403, sdksandbox.CodeProfileNotAllowed)

	code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"profile": "python", "network": "internet", "ttl_seconds": 300, "run_id": "job-1"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	box := out["box"].(map[string]any)
	id := box["id"].(string)
	if box["profile"] != "python" || box["run_id"] != "job-1" || box["expires_at"] == "" || box["max_expires_at"] == "" {
		t.Errorf("box: %v", box)
	}
	fb, _ := e.client.box(id)
	if fb.spec.TimeoutSeconds != 300 || fb.spec.Template != "python" || fb.spec.Labels[sdksandbox.LabelApp] != app.ID {
		t.Errorf("spec: %+v", fb.spec)
	}

	code, out = e.do("PUT", "/api/sdk/sandbox/boxes/"+id+"/files", tok, map[string]any{"files": []map[string]any{
		{"path": "main.py", "content": "print(1)"},
		{"path": "data/x.bin", "content_b64": base64.StdEncoding.EncodeToString([]byte{0, 1, 2})},
	}})
	if code != 200 || out["written"] != float64(2) {
		t.Fatalf("write: %d %v", code, out)
	}
	if string(fb.files["/workspace/main.py"]) != "print(1)" || !bytes.Equal(fb.files["/workspace/data/x.bin"], []byte{0, 1, 2}) {
		t.Errorf("files: %v", fb.files)
	}
	code, out = e.do("PUT", "/api/sdk/sandbox/boxes/"+id+"/files", tok, map[string]any{"files": []map[string]any{{"path": "../etc/passwd", "content": "x"}}})
	if code != 400 {
		t.Errorf("a path out of the workspace: %d %v", code, out)
	}

	code, out = e.do("GET", "/api/sdk/sandbox/boxes/"+id+"/files?path=data/x.bin", tok, nil)
	if _, has := out["truncated"]; code != 200 || out["content_b64"] != base64.StdEncoding.EncodeToString([]byte{0, 1, 2}) || out["size"] != float64(3) || has {
		t.Errorf("read: %d %v", code, out)
	}
	// M5: a file over the max is refused whole, never cut.
	code, out = e.do("GET", "/api/sdk/sandbox/boxes/"+id+"/files?path=data/x.bin&max=2", tok, nil)
	wantRefusal(t, "a file over the max", code, out, 413, sdksandbox.CodeTooLarge)
	code, out = e.do("GET", "/api/sdk/sandbox/boxes/"+id+"/files?path=nope.txt", tok, nil)
	wantRefusal(t, "missing file", code, out, 404, sdksandbox.CodeNotFound)

	e.client.exec = func(spec sandboxremote.ExecSpec) (string, string, int) {
		return "out:" + strings.Join(spec.Argv, " ") + "\n", "warn " + sdkTestSecret + "\n", 0
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"ls", "-l"}, "env": map[string]string{"A": "1"}})
	if code != 200 {
		t.Fatalf("exec argv: %d %v", code, out)
	}
	res := out["result"].(map[string]any)
	if res["outcome"] != "ok" || res["stdout"] != "out:ls -l\n" || res["exec_id"] == "" {
		t.Errorf("exec argv: %v", res)
	}

	// Code goes to the runtime's file and runs with its interpreter.
	e.client.exec = func(spec sandboxremote.ExecSpec) (string, string, int) { return strings.Join(spec.Argv, " "), "", 3 }
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"code": "print(2)", "runtime": "python"})
	res = out["result"].(map[string]any)
	if code != 200 || res["outcome"] != "error" || res["exit_code"] != float64(3) || !strings.Contains(res["stdout"].(string), "/workspace/") {
		t.Errorf("exec code: %d %v", code, res)
	}

	// Streamed: stdout and stderr events, then exit.
	e.client.exec = func(sandboxremote.ExecSpec) (string, string, int) { return "a\n", "b\n", 0 }
	rec := e.raw("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}, "stream": true}, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("stream: %d %s", rec.Code, rec.Body.String())
	}
	var types []string
	sc := bufio.NewScanner(rec.Body)
	for sc.Scan() {
		var ev sdksandbox.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		types = append(types, ev.Type)
		if ev.Type == sdksandbox.EventExit && (ev.Result == nil || ev.Result.Outcome != "ok" || ev.Result.Stdout != "") {
			t.Errorf("exit event: %+v", ev.Result)
		}
	}
	if len(types) < 3 || types[len(types)-1] != sdksandbox.EventExit {
		t.Errorf("stream events: %v", types)
	}

	code, out = e.do("DELETE", "/api/sdk/sandbox/boxes/"+id, tok, nil)
	if code != 200 || out["deleted"] != true {
		t.Fatalf("delete: %d %v", code, out)
	}
	if _, err := e.client.box(id); !errors.Is(err, sandboxremote.ErrNotFound) {
		t.Errorf("the box was not deleted on the node")
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
	wantRefusal(t, "a deleted box", code, out, 404, sdksandbox.CodeNotFound)

	f := e.apps()
	if len(f.Runs) != 1 || f.Runs[0].EndReason != sdkEndStopped || f.Runs[0].Execs != 3 || f.Runs[0].BoxID != id {
		t.Errorf("runs: %+v", f.Runs)
	}
	if recs := hostedLoadRecords(e.dir); len(recs) != 0 {
		t.Errorf("a teardown record is left after the delete: %+v", recs)
	}
}

// TestSDKSandboxOtherAppsBox: an app never reaches another app's box.
func TestSDKSandboxOtherAppsBox(t *testing.T) {
	e := newSDKTestEnv(t)
	tokA, _ := e.mint("a")
	tokB, _ := e.mint("b")
	id := e.createBox(tokA, map[string]any{})
	for _, c := range []struct{ method, path string }{
		{"DELETE", "/api/sdk/sandbox/boxes/" + id},
		{"GET", "/api/sdk/sandbox/boxes/" + id + "/files?path=x"},
		{"POST", "/api/sdk/sandbox/boxes/" + id + "/extend"},
	} {
		var body any
		if c.method == "POST" {
			body = map[string]any{}
		}
		code, out := e.do(c.method, c.path, tokB, body)
		wantRefusal(t, c.method+" "+c.path, code, out, 404, sdksandbox.CodeNotFound)
	}
}

// TestSDKSandboxExtend: an extension moves the deadline, never past the
// box's whole life; at the cap it is lifetime_cap.
func TestSDKSandboxExtend(t *testing.T) {
	e := newSDKTestEnv(t)
	e.cfg.Terminal.Sandbox.Apps.TimeoutSeconds = 120
	e.cfg.Terminal.Sandbox.Apps.MaxLifetimeSeconds = 300
	tok, _ := e.mint("ext")
	id := e.createBox(tok, map[string]any{"ttl_seconds": 60})

	// Later, so the extension moves the deadline.
	base := time.Now()
	e.s.now = func() time.Time { return base.Add(50 * time.Second) }
	code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
	if code != 200 {
		t.Fatalf("extend: %d %v", code, out)
	}
	if len(e.client.extended) != 1 || e.client.extended[0] > 120 || e.client.extended[0] < 60 {
		t.Errorf("extended by %v", e.client.extended)
	}
	exp, _ := time.Parse(time.RFC3339, out["box"].(map[string]any)["expires_at"].(string))
	maxExp, _ := time.Parse(time.RFC3339, out["box"].(map[string]any)["max_expires_at"].(string))
	if exp.After(maxExp) {
		t.Errorf("extended past the whole life: %v > %v", exp, maxExp)
	}

	// Near the end of the whole life: the extension stops at the cap, then
	// the next is refused.
	e.s.now = func() time.Time { return base.Add(250 * time.Second) }
	e.s.mu.Lock()
	b := e.s.boxes[id]
	b.Deadline = base.Add(290 * time.Second)
	e.s.mu.Unlock()
	if code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 120}); code != 200 {
		t.Fatalf("extend to the cap: %d %v", code, out)
	}
	e.s.mu.Lock()
	atCap := !e.s.boxes[id].Deadline.Before(e.s.boxes[id].MaxDeadline)
	e.s.mu.Unlock()
	if !atCap {
		t.Errorf("the extension did not reach the cap")
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
	wantRefusal(t, "at the cap", code, out, 409, sdksandbox.CodeLifetimeCap)

	// A backend without the timeout API cannot extend.
	e2 := newSDKTestEnv(t)
	plain := newFakeBoxClient()
	e2.s.connect = func(tg sdkTarget) (sdkConn, error) {
		v, _ := sandboxremote.VendorFor(tg.Backend)
		return sdkConn{sdkTarget: tg, vendor: v, client: plain}, nil
	}
	tok2, _ := e2.mint("noext")
	id2 := e2.createBox(tok2, map[string]any{})
	code, out = e2.do("POST", "/api/sdk/sandbox/boxes/"+id2+"/extend", tok2, map[string]any{})
	wantRefusal(t, "no extender", code, out, 409, sdksandbox.CodeLifetimeCap)
}

// TestSDKSandboxQuota: boxes at once, runs a minute and the day's
// box-minutes, and the hosted daily cap.
func TestSDKSandboxQuota(t *testing.T) {
	e := newSDKTestEnv(t)
	e.cfg.Terminal.Sandbox.Apps.BoxesAtOnce = 1
	e.cfg.Terminal.Sandbox.Apps.RunsPerMinute = 2
	tok, _ := e.mint("quota")
	id := e.createBox(tok, map[string]any{})
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "boxes at once", code, out, 429, sdksandbox.CodeQuotaExceeded)

	for i := 0; i < 2; i++ {
		if code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}}); code != 200 {
			t.Fatalf("run %d: %d %v", i, code, out)
		}
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
	wantRefusal(t, "runs a minute", code, out, 429, sdksandbox.CodeQuotaExceeded)
	// Streamed, the refusal is an error event.
	rec := e.raw("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}, "stream": true}, nil)
	if !strings.Contains(rec.Body.String(), `"type":"error"`) || !strings.Contains(rec.Body.String(), sdksandbox.CodeQuotaExceeded) {
		t.Errorf("streamed refusal: %s", rec.Body.String())
	}

	// The day's box-minutes.
	e3 := newSDKTestEnv(t)
	e3.cfg.Terminal.Sandbox.Apps.BoxMinutesPerDay = 20
	tok3, _ := e3.mint("day")
	id3 := e3.createBox(tok3, map[string]any{})
	if code, out = e3.do("DELETE", "/api/sdk/sandbox/boxes/"+id3, tok3, nil); code != 200 {
		t.Fatal(code, out)
	}
	if err := sdkUpdateApps(e3.dir, func(f *sdkAppsFile) error {
		for id := range f.Minutes {
			f.book(id, time.Now(), 20)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	code, out = e3.do("POST", "/api/sdk/sandbox/boxes", tok3, map[string]any{})
	wantRefusal(t, "box-minutes a day", code, out, 429, sdksandbox.CodeQuotaExceeded)

	// The hosted daily cap counts every box on the backend.
	e4 := newSDKTestEnv(t)
	e4.cfg.Terminal.Sandbox.Hosted.DailyBoxMinutes = 10
	e4.cfg.Terminal.Sandbox.Hosted.LimitsSet.DailyBoxMinutes = true
	tok4, _ := e4.mint("hosted-cap")
	code, out = e4.do("POST", "/api/sdk/sandbox/boxes", tok4, map[string]any{})
	// A 15-minute box does not fit a 10-minute day: refused, never booked
	// past the cap.
	wantRefusal(t, "hosted daily cap", code, out, 429, sdksandbox.CodeQuotaExceeded)
	if e4.connects.Load() != 0 && len(e4.client.calls) != 0 {
		t.Errorf("a box past the hosted cap reached the node: %v", e4.client.calls)
	}
}

// TestSDKSandboxOneShot: run creates a box, writes the files, runs the
// code and deletes the box, even when the run fails.
func TestSDKSandboxOneShot(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("oneshot")
	e.client.exec = func(spec sandboxremote.ExecSpec) (string, string, int) { return "42\n", "", 1 }
	code, out := e.do("POST", "/api/sdk/sandbox/run", tok, map[string]any{
		"code": "print(42)", "runtime": "python", "files": []map[string]any{{"path": "in.txt", "content": "x"}},
	})
	if code != 200 {
		t.Fatalf("run: %d %v", code, out)
	}
	res := out["result"].(map[string]any)
	if res["stdout"] != "42\n" || res["outcome"] != "error" || res["exit_code"] != float64(1) {
		t.Errorf("result: %v", res)
	}
	f := e.apps()
	if len(f.Runs) != 1 || f.Runs[0].EndReason != sdkEndOneShot {
		t.Errorf("runs: %+v", f.Runs)
	}
	for _, b := range e.client.boxes {
		if !b.deleted || string(b.files["/workspace/in.txt"]) != "x" {
			t.Errorf("box %s: deleted %v files %v", b.id, b.deleted, b.files)
		}
	}
}

// TestSDKSandboxCreateFailures: a failed create books nothing and leaves
// no record; a lost create keeps its record for the leftovers list.
func TestSDKSandboxCreateFailures(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("fail")
	e.client.createErr = errors.New("node said no for " + sdkTestSecret)
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "create failed", code, out, 502, sdksandbox.CodeBackendError)
	if recs := hostedLoadRecords(e.dir); len(recs) != 0 {
		t.Errorf("a failed create left a record: %+v", recs)
	}
	f := e.apps()
	if len(f.Runs) != 1 || f.Runs[0].EndReason != sdkEndFailed || f.Runs[0].Minutes != 0 {
		t.Errorf("runs: %+v", f.Runs)
	}

	// M1: a lost create is resolved off the request: the box made under
	// its label is deleted, the record removed and the minutes returned.
	e.client.createErr = nil
	e.client.loseCreate = true
	code, _ = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	if code == 201 {
		t.Fatal("a lost create answered a box")
	}
	e.s.bg.Wait()
	if recs := hostedLoadRecords(e.dir); len(recs) != 0 {
		t.Fatalf("a resolved lost create left a record: %+v", recs)
	}
	for _, b := range e.client.boxes {
		if !b.deleted {
			t.Errorf("the lost create's box %s was not deleted", b.id)
		}
	}
	f = e.apps()
	if r := f.Runs[len(f.Runs)-1]; r.EndReason != sdkEndLost || r.EndedAt.IsZero() || r.Minutes > 1 {
		t.Errorf("the lost run: %+v", r)
	}
	if m := f.minutesOn(f.Runs[0].App, sandboxremote.DayOf(time.Now())); m > 1 {
		t.Errorf("the lost create's minutes were not returned: %d", m)
	}
	e.s.mu.Lock()
	open := e.s.openLocked(f.Runs[0].App)
	e.s.mu.Unlock()
	if open != 0 {
		t.Errorf("a resolved create still counts as open: %d", open)
	}

	// A lost create whose label cannot be listed keeps its record, shown
	// in the leftovers list, and the next sweep resolves it.
	e.client.loseCreate = true
	e.client.listErr = errors.New("list down")
	code, _ = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	if code == 201 {
		t.Fatal("a lost create answered a box")
	}
	e.s.bg.Wait()
	recs := hostedLoadRecords(e.dir)
	if len(recs) != 1 || recs[0].State != sandboxremote.StateCreateLost {
		t.Fatalf("an unresolved lost create's record: %+v", recs)
	}
	if list := hostedLeftoverList(e.dir); len(list) != 1 {
		t.Errorf("an unresolved lost create is not a leftover: %+v", list)
	}
	e.client.listErr = nil
	if n := e.s.sweepLeftovers(context.Background()); n != 1 {
		t.Errorf("the sweep cleared %d", n)
	}
	if recs := hostedLoadRecords(e.dir); len(recs) != 0 {
		t.Errorf("records left: %+v", recs)
	}
}

// TestSDKSandboxSweepLeftovers (M2, S2): an app's box is live in the
// hosted leftovers list while the daemon that made it beats; a second
// daemon on the same directory leaves it alone; once the first stops, the
// next one's sweep deletes the box and ends its run as lost, and never
// sweeps its own boxes.
func TestSDKSandboxSweepLeftovers(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("sweep")
	id := e.createBox(tok, map[string]any{})
	recs := hostedLoadRecords(e.dir)
	if len(recs) != 1 || recs[0].Extra[sdkInstanceKey] != e.s.instance {
		t.Fatalf("the box's record: %+v", recs)
	}
	if list := hostedLeftoverList(e.dir); len(list) != 0 {
		t.Errorf("a live app box is listed as a leftover: %+v", list)
	}
	if err := hostedDeleteRun(context.Background(), e.dir, recs[0].RunID, false, io.Discard); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a non-forced delete of a live app box: %v", err)
	}

	// A second daemon on the same machine.
	next := newSDKTestEnv(t)
	next.dir, next.client = e.dir, e.client
	next.s = newSDKSandbox("", e.dir, nil)
	next.s.pid = 4243
	t.Cleanup(next.s.bg.Wait)
	next.s.load, next.s.floors = e.s.load, e.s.floors
	next.s.connect = e.s.connect
	next.mux = http.NewServeMux()
	for _, r := range next.s.appRoutes() {
		next.mux.Handle(r.Pattern, r.Handler)
	}
	if next.s.instance == e.s.instance {
		t.Fatal("two starts share an instance mark")
	}
	if n := next.s.sweepLeftovers(context.Background()); n != 0 {
		t.Fatalf("a second daemon swept the first one's live box (%d)", n)
	}
	if _, err := e.client.box(id); err != nil {
		t.Fatal("the first daemon's live box was deleted")
	}

	// The first daemon stops: its box is a leftover until swept.
	e.s.unbeat()
	if list := hostedLeftoverList(e.dir); len(list) != 1 {
		t.Errorf("the stopped daemon's box is not a leftover: %+v", list)
	}
	if n := next.s.sweepLeftovers(context.Background()); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if _, err := e.client.box(id); !errors.Is(err, sandboxremote.ErrNotFound) {
		t.Error("the left box was not deleted")
	}
	f := e.apps()
	if f.Runs[0].EndReason != sdkEndLost || f.Runs[0].EndedAt.IsZero() {
		t.Errorf("run: %+v", f.Runs[0])
	}
	if recs := hostedLoadRecords(e.dir); len(recs) != 0 {
		t.Errorf("records left: %+v", recs)
	}
	// Its own boxes are never swept.
	id2 := next.createBox(tok, map[string]any{})
	if n := next.s.sweepLeftovers(context.Background()); n != 0 {
		t.Errorf("swept its own box (%d)", n)
	}
	if _, err := e.client.box(id2); err != nil {
		t.Error("its own box was deleted")
	}
}

// TestSDKSandboxRevokeDeletesBoxes: a revoke from the dashboard deletes the
// app's open boxes; one from the CLI is noticed at the next request.
func TestSDKSandboxRevokeDeletesBoxes(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("rev")
	id := e.createBox(tok, map[string]any{})
	if err := sdkRevoke(e.dir, app.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	tok2, _ := e.mint("other")
	e.do("GET", "/api/sdk/sandbox/status", tok2, nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := e.client.box(id); errors.Is(err, sandboxremote.ErrNotFound) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the revoked app's box was not deleted")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSDKSandboxIsolation: the org floors are judged on the row; a remote
// row the org forbids is refused.
func TestSDKSandboxIsolation(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("iso")
	e.floors = sandboxselect.Floors{AllowRemote: false}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "remote forbidden", code, out, 403, sdksandbox.CodeIsolationRefused)
	e.floors = sandboxselect.Floors{AllowRemote: true}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"min_isolation": "hw_vm"})
	wantRefusal(t, "a class the node does not offer", code, out, 409, sdksandbox.CodeIsolationRefused)
	if len(e.client.calls) != 0 {
		t.Errorf("a refused create reached the node: %v", e.client.calls)
	}
}

// sdkDash sends a dashboard request with the confirm token.
func (e *sdkTestEnv) sdkDash(method, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	tokRec := e.raw("GET", "/api/sdk/apps", "", nil, nil)
	var confirm string
	for _, c := range tokRec.Result().Cookies() {
		if c.Name == hostedConfirmCookie {
			confirm = c.Value
		}
	}
	if confirm == "" {
		e.t.Fatalf("no confirm cookie: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hostedConfirmHeader, confirm)
	req.AddCookie(&http.Cookie{Name: hostedConfirmCookie, Value: confirm})
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

// TestSDKSandboxDashboard: list, mint (consent required, token shown
// once), revoke and consent; an agent's process is refused; off is off.
func TestSDKSandboxDashboard(t *testing.T) {
	e := newSDKTestEnv(t)
	rec := e.sdkDash("POST", "/api/sdk/apps/mint", map[string]any{"name": "dash"})
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), sdksandbox.CodeConsentRequired) {
		t.Errorf("mint without consent: %d %s", rec.Code, rec.Body.String())
	}
	rec = e.sdkDash("POST", "/api/sdk/apps/mint", map[string]any{"name": "dash", "profiles": []string{"python"}, "consent": true})
	if rec.Code != 201 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	var minted map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &minted)
	tok, _ := minted["token"].(string)
	id, _ := minted["app_id"].(string)
	if !sdkapptoken.LooksLikeToken(tok) || minted["env"] != sdkapptoken.EnvName {
		t.Fatalf("mint: %v", minted)
	}
	code, _ := e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	if code != 200 {
		t.Errorf("the minted token does not work: %d", code)
	}

	rec = e.raw("GET", "/api/sdk/apps", "", nil, nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), tok) || strings.Contains(rec.Body.String(), sdkapptoken.Hash(tok)) {
		t.Fatalf("list: %d (a token or its hash in the list?)", rec.Code)
	}
	var list struct {
		Apps []sdkAppView `json:"apps"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Apps) != 1 || list.Apps[0].ID != id || list.Apps[0].MintedBy != sdkapptoken.MintedByDashboard || list.Apps[0].ConsentNeeded {
		t.Errorf("list: %+v", list.Apps)
	}

	// Another node: consent needed, then recorded.
	other := sdkTarget{Backend: sandboxremote.VendorSandHold, Endpoint: "https://other.example.com", Name: "SandHold"}
	sdkResolve = func(config.Config) (sdkTarget, *sdksandbox.Refusal) { return other, nil }
	rec = e.raw("GET", "/api/sdk/apps", "", nil, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if !list.Apps[0].ConsentNeeded {
		t.Error("consent not flagged for another node")
	}
	if rec = e.sdkDash("POST", "/api/sdk/apps/"+id+"/consent", map[string]any{"consent": true}); rec.Code != 200 {
		t.Fatalf("consent: %d %s", rec.Code, rec.Body.String())
	}
	f := e.apps()
	if !other.consented(f.find(id).Consent) {
		t.Error("consent not recorded")
	}

	// An AI agent's process is refused for every write.
	e.s.caller = func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return dashapi.InitiatorAgent, "s1"
	}
	for _, p := range []string{"/api/sdk/apps/mint", "/api/sdk/apps/" + id + "/revoke", "/api/sdk/apps/" + id + "/consent"} {
		rec = e.sdkDash("POST", p, map[string]any{"name": "x", "consent": true})
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "agent_initiated") {
			t.Errorf("agent %s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	e.s.caller = nil

	// No confirm token: refused.
	rec = e.raw("POST", "/api/sdk/apps/"+id+"/revoke", "", map[string]any{}, nil)
	if rec.Code != 403 {
		t.Errorf("revoke without the confirm token: %d", rec.Code)
	}
	if rec = e.sdkDash("POST", "/api/sdk/apps/"+id+"/revoke", nil); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	if code, _ = e.do("GET", "/api/sdk/sandbox/status", tok, nil); code == 200 {
		t.Error("a revoked token still works")
	}
	if rec = e.sdkDash("POST", "/api/sdk/apps/"+id+"/revoke", nil); rec.Code != 409 {
		t.Errorf("revoke twice: %d", rec.Code)
	}

	e.on = false
	if rec = e.raw("GET", "/api/sdk/apps", "", nil, nil); rec.Code != 404 {
		t.Errorf("off: %d", rec.Code)
	}
}

// sdkRunCLI runs `observer apps sandbox <args>` over the test env.
func sdkRunCLI(t *testing.T, e *sdkTestEnv, stdin string, args ...string) (string, string, error) {
	t.Helper()
	saveLoad, saveDir, saveNow := sdkSandboxCmdLoad, sdkCmdDir, sdkCmdNow
	sdkSandboxCmdLoad = func(string) (config.Config, bool) { return e.cfg, e.on }
	sdkCmdDir = func() (string, error) { return e.dir, nil }
	sdkCmdNow = time.Now
	t.Cleanup(func() { sdkSandboxCmdLoad, sdkCmdDir, sdkCmdNow = saveLoad, saveDir, saveNow })
	cmd := newAppsSandboxCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err := cmd.Execute()
	return out.String(), errOut.String(), err
}

// TestSDKSandboxCLI: mint (consent text, a default-no question, the token
// once on stdout), list, consent, revoke and runs; off refuses the mint.
func TestSDKSandboxCLI(t *testing.T) {
	e := newSDKTestEnv(t)
	saveInteractive := appsInteractive
	t.Cleanup(func() { appsInteractive = saveInteractive })
	appsInteractive = func(*cobra.Command) bool { return false }

	if _, _, err := sdkRunCLI(t, e, "", "token", "mint", "cli-app"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("mint without --yes off a terminal: %v", err)
	}
	appsInteractive = func(*cobra.Command) bool { return true }
	if _, _, err := sdkRunCLI(t, e, "\n", "token", "mint", "cli-app"); err == nil {
		t.Error("the question's default minted")
	}
	out, errOut, err := sdkRunCLI(t, e, "y\n", "token", "mint", "cli-app", "--profile", "python")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimSpace(out)
	if !sdkapptoken.LooksLikeToken(tok) || strings.Contains(errOut, tok) || !strings.Contains(errOut, "leave this machine") {
		t.Fatalf("mint: out %q err %q", out, errOut)
	}
	if code, _ := e.do("GET", "/api/sdk/sandbox/status", tok, nil); code != 200 {
		t.Errorf("the CLI's token does not work: %d", code)
	}

	out, _, err = sdkRunCLI(t, e, "", "token", "list", "--json")
	if err != nil || strings.Contains(out, tok) || strings.Contains(out, sdkapptoken.Hash(tok)) {
		t.Fatalf("list: %v %s", err, out)
	}
	var list struct{ Apps []sdkAppView }
	_ = json.Unmarshal([]byte(out), &list)
	if len(list.Apps) != 1 || list.Apps[0].Name != "cli-app" || list.Apps[0].MintedBy != sdkapptoken.MintedByCLI {
		t.Fatalf("list: %+v", list.Apps)
	}
	id := list.Apps[0].ID
	if out, _, err = sdkRunCLI(t, e, "", "token", "list"); err != nil || !strings.Contains(out, id) {
		t.Errorf("list table: %v %s", err, out)
	}

	if _, _, err = sdkRunCLI(t, e, "", "token", "consent", id, "--yes"); err != nil {
		t.Errorf("consent: %v", err)
	}

	box := e.createBox(tok, map[string]any{"profile": "python"})
	out, _, err = sdkRunCLI(t, e, "", "runs", "--json")
	if err != nil || !strings.Contains(out, box) {
		t.Errorf("runs: %v %s", err, out)
	}
	if out, _, err = sdkRunCLI(t, e, "", "runs", "--app", id); err != nil || !strings.Contains(out, "cli-app") {
		t.Errorf("runs table: %v %s", err, out)
	}

	if _, _, err = sdkRunCLI(t, e, "", "token", "revoke", "nope"); err == nil {
		t.Error("revoke of a bad id")
	}
	if _, _, err = sdkRunCLI(t, e, "", "token", "revoke", id); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if code, _ := e.do("GET", "/api/sdk/sandbox/status", tok, nil); code == 200 {
		t.Error("the revoked token works")
	}

	if out, _, err = sdkRunCLI(t, e, "", "status", "--json"); err != nil || !strings.Contains(out, `"on":true`) {
		t.Errorf("status: %v %s", err, out)
	}
	e.on = false
	if _, _, err = sdkRunCLI(t, e, "", "token", "mint", "x", "--yes"); err == nil {
		t.Error("mint while off")
	}
	if out, _, err = sdkRunCLI(t, e, "", "status"); err != nil || !strings.Contains(out, "off") {
		t.Errorf("status off: %v %s", err, out)
	}
}

// TestSDKSandboxStoreFile: the app store is owner-only and never holds a
// token.
func TestSDKSandboxStoreFile(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("file")
	b, err := os.ReadFile(sdkAppsPath(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), tok) || !strings.Contains(string(b), sdkapptoken.Hash(tok)) {
		t.Errorf("the store holds the token, or not its hash")
	}
	if fi, err := os.Stat(sdkAppsPath(e.dir)); err == nil && fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("the store is %v", fi.Mode().Perm())
	}
}

// TestSDKSandboxTrimRuns keeps open runs and the newest ended ones.
func TestSDKSandboxTrimRuns(t *testing.T) {
	now := time.Now()
	var runs []sdkRunRecord
	for i := 0; i < 5; i++ {
		r := sdkRunRecord{RunLabel: string(rune('a' + i))}
		if i != 0 {
			r.EndedAt = now
		}
		runs = append(runs, r)
	}
	got := sdkTrimRuns(runs, 3)
	if len(got) != 3 || got[0].RunLabel != "a" || got[2].RunLabel != "e" {
		t.Errorf("trim: %+v", got)
	}
}
