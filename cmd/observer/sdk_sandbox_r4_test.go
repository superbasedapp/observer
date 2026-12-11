//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// sdkRealConfig writes a config that turns app boxes on over a SandHold
// node listed beside bwrap, points the facility at it through the real
// loader (sdkSandboxLoad, which composes the managed body) and the real
// backend pick, and mints a token consenting on the node it resolves.
func sdkRealConfig(t *testing.T, e *sdkTestEnv) string {
	t.Helper()
	requireUnstampedBuild(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SANDHOLD_URL", "https://node.example.com")
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	body := "[components]\nadd = [\"" + sdkSandboxComponent + "\", \"" + sandholdComponent + "\"]\n\n" +
		"[terminal.sandbox]\nenabled = true\nbackends = [\"bwrap\", \"" + sandboxremote.VendorSandHold + "\"]\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	e.s.load = func() (config.Config, bool) { return sdkSandboxLoad(cfgPath) }
	saveResolve := sdkResolve
	sdkResolve = sdkResolveTarget
	t.Cleanup(func() { sdkResolve = saveResolve })
	cfg, on := sdkSandboxLoad(cfgPath)
	if !on {
		t.Fatal("the facility is off in the test config")
	}
	tg, ref := sdkResolveTarget(cfg)
	if ref != nil || tg.Backend != sandboxremote.VendorSandHold {
		t.Fatalf("target = %+v, %v", tg, ref)
	}
	tok, _, err := sdkMint(e.dir, sdkapptoken.MintRequest{Name: "managed", By: sdkapptoken.MintedByCLI}, &tg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// sdkObserveManaged puts body in force on the process overlay.
func sdkObserveManaged(t *testing.T, version int64, p orgcontract.SandboxManagedPolicyV1) {
	t.Helper()
	processSandboxManaged.observe(orgclient.ManagedPullOutcome{
		Rail: "sandbox", InForce: true, Version: version, ExpiresAt: time.Now().Add(time.Hour).Unix(), Body: managedBody(t, p),
	})
}

// TestSDKSandboxManagedPolicy: the app path reads the effective sandbox
// block a terminal launch reads. A managed body in force that drops sandhold
// from backends, or empties the list (which turns enabled off), refuses the
// create before any node call; with the body cleared the create goes
// through again.
func TestSDKSandboxManagedPolicy(t *testing.T) {
	resetSandboxManaged(t)
	e := newSDKTestEnv(t)
	tok := sdkRealConfig(t, e)

	if code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{}); code != http.StatusCreated {
		t.Fatalf("no managed body: %d %v", code, out)
	}
	creates := func() int {
		n := 0
		for _, c := range e.client.calls {
			if c == "create" {
				n++
			}
		}
		return n
	}
	before := creates()

	// The org's list keeps bwrap only: sandhold is no longer listed.
	sdkObserveManaged(t, 2, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{"bwrap"}})
	if got := effectiveSandboxConfig(mustLoadCfg(t, e)); strings.Join(got.Backends, ",") != "bwrap" {
		t.Fatalf("the body did not compose: %+v", got.Backends)
	}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "sandhold dropped by the org", code, out, 503, sdksandbox.CodeNoBackend)
	code, out = e.do("POST", "/api/sdk/sandbox/run", tok, map[string]any{"code": "print(1)", "runtime": "python"})
	wantRefusal(t, "one-shot with sandhold dropped", code, out, 503, sdksandbox.CodeNoBackend)

	// An empty list enables no backend and turns the sandbox off.
	sdkObserveManaged(t, 3, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{}})
	code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "an emptied list", code, out, 503, sdksandbox.CodeSandboxOff)
	if creates() != before {
		t.Fatalf("a refused create reached the node: %v", e.client.calls)
	}

	// Cleared: the local block is in force again.
	processSandboxManaged.observe(orgclient.ManagedPullOutcome{Rail: "sandbox", State: orgclient.ManagedPullStateCleared})
	if code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{}); code != http.StatusCreated {
		t.Fatalf("after the clear: %d %v", code, out)
	}
}

// mustLoadCfg is the config the facility loads now.
func mustLoadCfg(t *testing.T, e *sdkTestEnv) config.Config {
	t.Helper()
	cfg, on := e.s.load()
	if !on {
		t.Fatal("the facility is off")
	}
	return cfg
}

// TestSDKSandboxManagedPolicyExtend: a box made before the org dropped its
// backend is not extended; it can still be used and deleted.
func TestSDKSandboxManagedPolicyExtend(t *testing.T) {
	resetSandboxManaged(t)
	e := newSDKTestEnv(t)
	tok := sdkRealConfig(t, e)
	id := e.createBox(tok, map[string]any{})
	sdkObserveManaged(t, 2, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{"bwrap"}})
	code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 600})
	wantRefusal(t, "extend after the org dropped sandhold", code, out, 503, sdksandbox.CodeNoBackend)
	if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"echo", "hi"}}); code != http.StatusOK {
		t.Fatalf("exec on an open box: %d %v", code, out)
	}
	if code, out := e.do("DELETE", "/api/sdk/sandbox/boxes/"+id, tok, nil); code != http.StatusOK {
		t.Fatalf("delete: %d %v", code, out)
	}
}

// TestSDKSandboxSwitchedOff: [terminal.sandbox].enabled = false refuses app
// boxes as it refuses terminals: no create, no one-shot run and no
// extension, with the terminal wording; a box already open runs to its
// deadline and can still be used and deleted. The CLI status and the
// dashboard list say why.
func TestSDKSandboxSwitchedOff(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("switch")
	id := e.createBox(tok, map[string]any{})
	e.cfg.Terminal.Sandbox.Enabled = false
	calls := len(e.client.calls)

	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "create while off", code, out, 503, sdksandbox.CodeSandboxOff)
	if m, _ := out["message"].(string); !strings.Contains(m, "[terminal.sandbox].enabled is false") || !strings.Contains(m, "Terminals > Settings > Sandbox isolation") {
		t.Fatalf("not the terminal wording: %q", m)
	}
	code, out = e.do("POST", "/api/sdk/sandbox/run", tok, map[string]any{"code": "print(1)", "runtime": "python"})
	wantRefusal(t, "one-shot while off", code, out, 503, sdksandbox.CodeSandboxOff)
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 600})
	wantRefusal(t, "extend while off", code, out, 503, sdksandbox.CodeSandboxOff)
	if len(e.client.calls) != calls {
		t.Fatalf("a refused call reached the node: %v", e.client.calls[calls:])
	}
	if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"echo", "hi"}}); code != http.StatusOK {
		t.Fatalf("exec on an open box: %d %v", code, out)
	}

	rec := e.raw("GET", "/api/sdk/apps", "", nil, nil)
	if !strings.Contains(rec.Body.String(), "[terminal.sandbox].enabled is false") {
		t.Fatalf("the dashboard list does not say why: %s", rec.Body.String())
	}
	stdout, _, err := sdkRunCLI(t, e, "", "status")
	if err != nil || !strings.Contains(stdout, "[terminal.sandbox].enabled is false") {
		t.Fatalf("status: %v %q", err, stdout)
	}

	if code, out := e.do("DELETE", "/api/sdk/sandbox/boxes/"+id, tok, nil); code != http.StatusOK {
		t.Fatalf("delete while off: %d %v", code, out)
	}
	e.cfg.Terminal.Sandbox.Enabled = true
	if code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{}); code != http.StatusCreated {
		t.Fatalf("on again: %d %v", code, out)
	}
}

// TestSDKSandboxExtendOtherNode: a box whose node is no longer where app
// boxes go is not extended.
func TestSDKSandboxExtendOtherNode(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("moved")
	id := e.createBox(tok, map[string]any{})
	saveResolve := sdkResolve
	t.Cleanup(func() { sdkResolve = saveResolve })
	sdkResolve = func(config.Config) (sdkTarget, *sdksandbox.Refusal) {
		other := sdkTestTarget
		other.Endpoint = "https://other.example.com"
		return other, nil
	}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 600})
	// The app's consent names the old node, so the move is a consent refusal.
	wantRefusal(t, "extend on a moved node", code, out, 409, sdksandbox.CodeConsentRequired)
	// With the person's consent for the new node, the box on the old one is
	// still not extended.
	moved, _ := sdkResolve(e.cfg)
	if err := sdkRecordConsent(e.dir, e.apps().Apps[0].ID, moved, sdkapptoken.MintedByCLI, time.Now()); err != nil {
		t.Fatal(err)
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 600})
	wantRefusal(t, "extend on the old node", code, out, 409, sdksandbox.CodeNoBackend)
	for _, c := range e.client.calls {
		if c == "extend" {
			t.Fatal("a refused extension reached the node")
		}
	}
}

// TestSDKSandboxGracefulStop: a daemon that stops deletes the boxes it
// holds before its beat goes, ends their runs as stopped and removes their
// records; a create after the stop is refused before any node call.
func TestSDKSandboxGracefulStop(t *testing.T) {
	sdkIsolateStops(t)
	e := newSDKTestEnv(t)
	tok, _ := e.mint("stop")
	e.createBox(tok, map[string]any{})
	e.createBox(tok, map[string]any{})
	ctx, cancel := context.WithCancel(context.Background())
	e.s.start(ctx)
	beat := sdkBeatPath(e.dir, e.s.instance)
	if _, err := os.Stat(beat); err != nil {
		t.Fatalf("no beat while boxes are held: %v", err)
	}
	cancel()
	runSDKSandboxStops()
	if n := e.liveBoxes(); n != 0 {
		t.Fatalf("%d boxes left on the node", n)
	}
	for _, r := range e.apps().Runs {
		if r.EndedAt.IsZero() || r.EndReason != sdkEndStopped {
			t.Fatalf("run not ended as stopped: %+v", r)
		}
	}
	if recs := e.records(); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
	if _, err := os.Stat(beat); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the beat file stays: %v", err)
	}
	e.client.mu.Lock()
	calls := len(e.client.calls)
	e.client.mu.Unlock()
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "create after the stop", code, out, 503, sdksandbox.CodeUnavailable)
	e.client.mu.Lock()
	after := slices.Clone(e.client.calls)
	e.client.mu.Unlock()
	if len(after) != calls {
		t.Fatalf("a create after the stop reached the node: %v", after[calls:])
	}
	// A tick after the stop writes no beat.
	e.s.tick()
	if _, err := os.Stat(beat); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a tick after the stop wrote the beat again")
	}
}

// TestSDKSandboxGracefulStopBounded: the stop's deletes run in parallel,
// each bounded; a delete that does not finish keeps its record and its
// run open, the beat goes, and the next start sweeps the box.
func TestSDKSandboxGracefulStopBounded(t *testing.T) {
	sdkIsolateStops(t)
	saveWait := sdkStopWait
	sdkStopWait = 300 * time.Millisecond
	t.Cleanup(func() { sdkStopWait = saveWait })
	e := newSDKTestEnv(t)
	tok, _ := e.mint("hang")
	e.createBox(tok, map[string]any{})
	e.createBox(tok, map[string]any{})
	e.client.deleteHang.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	e.s.start(ctx)
	cancel()
	start := time.Now()
	runSDKSandboxStops()
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the stop took %s", took)
	}
	if got := e.client.deletingMax.Load(); got != 2 {
		t.Fatalf("the deletes were not run together: at most %d at once", got)
	}
	if recs := e.records(); len(recs) != 2 {
		t.Fatalf("records = %d, want both kept for the sweep", len(recs))
	}
	for _, r := range e.apps().Runs {
		if !r.EndedAt.IsZero() {
			t.Fatalf("a run whose box was not deleted ended: %+v", r)
		}
	}
	if list := hostedLeftoverList(e.dir); len(list) != 2 {
		t.Fatalf("the kept boxes are not leftovers: %+v", list)
	}

	// The next start sweeps them.
	e.client.deleteHang.Store(false)
	next := newSDKTestEnv(t)
	next.dir, next.client = e.dir, e.client
	next.s = newSDKSandbox("", e.dir, nil)
	t.Cleanup(next.s.bg.Wait)
	next.s.load, next.s.floors, next.s.connect = e.s.load, e.s.floors, e.s.connect
	if n := next.s.sweepLeftovers(context.Background()); n != 2 {
		t.Fatalf("swept %d", n)
	}
	if n := e.liveBoxes(); n != 0 {
		t.Fatalf("%d boxes left", n)
	}
}

// TestSDKSandboxRecordDeletedByPerson: a record a person deleted with
// `observer sandbox hosted delete` (--force for a held box: the box is
// deleted and the record removed) ends its run at the next tick, whether
// this daemon held the box or no daemon did, so the app's open boxes and
// the run list stop counting it.
func TestSDKSandboxRecordDeletedByPerson(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("forced")
	id := e.createBox(tok, map[string]any{})
	forceDelete := func(boxID string) {
		t.Helper()
		var rec sandboxremote.Record
		for _, r := range e.records() {
			if r.VendorID == boxID {
				rec = r
			}
		}
		if rec.RunID == "" {
			t.Fatalf("no record for %s", boxID)
		}
		if err := e.client.Delete(context.Background(), boxID); err != nil {
			t.Fatal(err)
		}
		rec.State = sandboxremote.StateGone
		if err := hostedRemoveRecord(e.dir, rec); err != nil {
			t.Fatal(err)
		}
	}
	openBoxes := func() int {
		for _, v := range sdkAppViews(e.apps(), sdkTestTarget, true, time.Now()) {
			if v.ID == app.ID {
				return v.OpenBoxes
			}
		}
		return -1
	}

	// The daemon holds the box.
	forceDelete(id)
	e.s.tick()
	if n := openBoxes(); n != 0 {
		t.Fatalf("open boxes = %d after the record went", n)
	}
	if r := e.onlyRun(); r.EndReason != sdkEndGone || r.EndedAt.IsZero() {
		t.Fatalf("run = %+v", r)
	}
	if b := e.s.box(app.ID, id); b != nil {
		t.Fatal("the daemon still tracks the box")
	}

	// No daemon holds the box (it stopped), and the run is older than a
	// create's window.
	id2 := e.createBox(tok, map[string]any{})
	e.s.mu.Lock()
	delete(e.s.boxes, id2)
	e.s.mu.Unlock()
	forceDelete(id2)
	e.s.tick()
	open := 0
	for _, r := range e.apps().Runs {
		if r.EndedAt.IsZero() {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("a young run with no record was ended (open = %d)", open)
	}
	later := time.Now().Add(sdkLiveFor + time.Minute)
	e.s.now = func() time.Time { return later }
	e.s.tick()
	for _, r := range e.apps().Runs {
		if r.EndedAt.IsZero() || r.EndReason != sdkEndGone {
			t.Fatalf("run not ended: %+v", r)
		}
	}
	if n := openBoxes(); n != 0 {
		t.Fatalf("open boxes = %d", n)
	}
}

// TestSDKSandboxRecordUnreadableKeepsRun: a record that cannot be checked
// (the runs directory unreadable) is not taken as deleted.
func TestSDKSandboxRecordUnreadableKeepsRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		// A file in the runs directory's place reads as a path not found
		// (fs.ErrNotExist) on Windows, so this shape is not an unreadable
		// record there.
		t.Skip("a file in the runs directory's place is not unreadable on windows")
	}
	e := newSDKTestEnv(t)
	tok, _ := e.mint("unreadable")
	id := e.createBox(tok, map[string]any{})
	runs := hostedRunsDir(e.dir)
	aside := runs + ".aside"
	if err := os.Rename(runs, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runs, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.s.endUnrecorded(time.Now().Add(time.Hour))
	if r := e.onlyRun(); !r.EndedAt.IsZero() {
		t.Fatalf("a run whose record could not be read was ended: %+v", r)
	}
	if e.s.box(e.apps().Apps[0].ID, id) == nil {
		t.Fatal("the box is no longer tracked")
	}
	_ = os.Remove(runs)
	_ = os.Rename(aside, runs)
}

// TestSDKSandboxRecordNoHelperPID: an app box's record names the daemon
// start, never a pid a forced delete would signal.
func TestSDKSandboxRecordNoHelperPID(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("pid")
	e.createBox(tok, map[string]any{})
	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	if pid, ok := recs[0].Extra[hostedHelperPIDKey]; ok {
		t.Fatalf("the record carries a helper pid %q", pid)
	}
	if recs[0].Extra[sdkInstanceKey] != e.s.instance {
		t.Fatalf("the record does not name the daemon start: %+v", recs[0].Extra)
	}
}

// TestSDKSandboxOrgFloorsMore judges the org floors TestSDKSandboxOrgFloors
// leaves out on an app box, per network: min_egress (a tier below it, or one
// the row only claims, is refused), require_refusal_audit (the SandHold row
// hands no refusals to this machine's audit on any tier), allowed_regions
// (judged on the region the node resolved to, as a terminal launch's is),
// and the org's pin of a host list with no host in common (the internet
// cannot keep to it). A refusal never reaches the node.
func TestSDKSandboxOrgFloorsMore(t *testing.T) {
	base := sandboxselect.Floors{AllowRemote: true, FloorAcceptsBeta: true}
	with := func(f func(*sandboxselect.Floors)) sandboxselect.Floors {
		out := base
		f(&out)
		return out
	}
	cases := []struct {
		name    string
		floors  sandboxselect.Floors
		pinned  bool
		network string
		ok      bool
		want    string
	}{
		{"min_egress proxy_only, no network", with(func(f *sandboxselect.Floors) { f.MinEgress = vocab.TierProxyOnly }), false, "none", true, ""},
		{"min_egress proxy_only, internet", with(func(f *sandboxselect.Floors) { f.MinEgress = vocab.TierProxyOnly }), false, "internet", false, "below the egress floor"},
		{"min_egress internet, internet only claimed", with(func(f *sandboxselect.Floors) { f.MinEgress = vocab.TierInternet }), false, "internet", false, "only claimed"},
		{"min_egress internet, no network", with(func(f *sandboxselect.Floors) { f.MinEgress = vocab.TierInternet }), false, "none", true, ""},
		{"require_refusal_audit, no network", with(func(f *sandboxselect.Floors) { f.RequireRefusalAudit = true }), false, "none", false, "require_refusal_audit"},
		{"require_refusal_audit, internet", with(func(f *sandboxselect.Floors) { f.RequireRefusalAudit = true }), false, "internet", false, "require_refusal_audit"},
		{"allowed_regions holds the node", with(func(f *sandboxselect.Floors) { f.AllowedRegions = []string{sandboxremote.RegionSandHoldNode} }), false, "none", true, ""},
		{"allowed_regions without the node", with(func(f *sandboxselect.Floors) { f.AllowedRegions = []string{"eu-west-1"} }), false, "none", false, "is not allowed"},
		{"allowed_regions empty", with(func(f *sandboxselect.Floors) { f.AllowedRegions = []string{} }), false, "none", false, "is not allowed"},
		{"pinned host list, internet", base, true, "internet", false, "Your organization's pin of terminal.sandbox.egress_allow_hosts (no host in common with this machine's list) is set, and a box on the internet"},
		{"pinned host list, no network", base, true, "none", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newSDKTestEnv(t)
			tok, _ := e.mint("floors-more")
			e.floors = tc.floors
			if tc.pinned {
				e.cfg.Terminal.Sandbox.PinnedNoEgressHost = "terminal.sandbox.egress_allow_hosts"
			}
			code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"network": tc.network})
			if tc.ok {
				if code != http.StatusCreated {
					t.Fatalf("refused: %d %v", code, out)
				}
				return
			}
			wantRefusal(t, tc.name, code, out, 403, sdksandbox.CodeIsolationRefused)
			if msg, _ := out["message"].(string); !strings.Contains(msg, tc.want) || strings.Contains(msg, ". is") {
				t.Errorf("message %q does not say %q as one sentence", msg, tc.want)
			}
			if len(e.client.calls) != 0 || e.connects.Load() != 0 {
				t.Fatalf("a refused create reached the node: %v", e.client.calls)
			}
		})
	}

	// A one-shot run is judged by the same floors.
	e := newSDKTestEnv(t)
	tok, _ := e.mint("floors-run")
	e.floors = with(func(f *sandboxselect.Floors) { f.RequireRefusalAudit = true })
	code, out := e.do("POST", "/api/sdk/sandbox/run", tok, map[string]any{"code": "print(1)", "runtime": "python"})
	wantRefusal(t, "one-shot run", code, out, 403, sdksandbox.CodeIsolationRefused)
	if len(e.client.calls) != 0 {
		t.Fatalf("a refused run reached the node: %v", e.client.calls)
	}
}

// sdkNoSandHoldEnv keeps SANDHOLD_URL and SANDHOLD_API_KEY out of a test:
// the row's policy reads where the key would come from.
func sdkNoSandHoldEnv(t *testing.T) {
	t.Helper()
	saved := sandholdLookupEnv
	sandholdLookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { sandholdLookupEnv = saved })
}

// sdkSaveSandHold saves this machine's connection to the test node: a
// person's own sign-in, or, with issuer set, an org connection.
func sdkSaveSandHold(t *testing.T, e *sdkTestEnv, url, issuer string, offers ...sandhold.Offer) {
	t.Helper()
	c := sandhold.Connection{Version: 1, URL: url, User: "alice", OrgIssuer: issuer, ConnectedAt: time.Now().UTC(), Offers: offers}
	if err := sandholdSaveConnection(e.dir, c); err != nil {
		t.Fatal(err)
	}
}

// sdkCreatedSpec is the spec the fake node was asked for by the only
// create.
func sdkCreatedSpec(t *testing.T, e *sdkTestEnv) sandboxremote.BoxSpec {
	t.Helper()
	e.client.mu.Lock()
	defer e.client.mu.Unlock()
	if len(e.client.boxes) != 1 {
		t.Fatalf("boxes = %d, want 1", len(e.client.boxes))
	}
	for _, b := range e.client.boxes {
		return b.spec
	}
	return sandboxremote.BoxSpec{}
}

// TestSDKSandboxOrgBoxPolicy: an app box on the SandHold row takes the
// row's org box policy a terminal launch takes (sandholdBoxPolicy): the
// organization's connection rule, its host list narrowing this machine's
// (on the internet tier only), strict network on any tier, and its
// isolation floor beside the app's, this machine's and the org's sandbox
// floor. A refusal is isolation_refused with the policy's own sentence and
// never reaches the node.
func TestSDKSandboxOrgBoxPolicy(t *testing.T) {
	const node = "https://node.example.com"
	process := sandhold.Offer{Tier: "shared", Class: vocab.ClassProcess, Networks: []string{"none", "internet"}}
	hwvm := sandhold.Offer{Tier: "vault", Class: vocab.ClassHWVM, Networks: []string{"none", "internet"}}
	type want struct {
		refused string // a refusal's words; "" for a create
		hosts   []string
		set     bool
		strict  bool
		iso     vocab.IsoClass
	}
	cases := []struct {
		name   string
		pub    config.TerminalSandboxSandHoldPublished
		local  []string
		offers []sandhold.Offer
		body   map[string]any
		want   want
	}{
		{
			"org connection required, personal connection",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, RequireOrgConnection: true},
			nil,
			[]sandhold.Offer{process},
			map[string]any{"network": "none"},
			want{refused: "Your organization requires the org connection for SandHold; run: observer sandbox connect --org."},
		},
		{
			"org host list on the internet",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{"pypi.org"}, NetworkAllowSet: true, NetworkStrict: true},
			nil,
			[]sandhold.Offer{process},
			map[string]any{"network": "internet"},
			want{hosts: []string{"pypi.org"}, set: true, strict: true},
		},
		{
			"org host list narrows this machine's",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{"pypi.org"}, NetworkAllowSet: true},
			[]string{"pypi.org", "example.com"},
			[]sandhold.Offer{process},
			map[string]any{"network": "internet"},
			want{hosts: []string{"pypi.org"}, set: true},
		},
		{
			"this machine's list alone",
			config.TerminalSandboxSandHoldPublished{},
			[]string{"pypi.org"},
			nil,
			map[string]any{"network": "internet"},
			want{hosts: []string{"pypi.org"}, set: true},
		},
		{
			"no network: strict, no list",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{"pypi.org"}, NetworkAllowSet: true, NetworkStrict: true},
			nil,
			[]sandhold.Offer{process},
			map[string]any{"network": "none"},
			want{strict: true},
		},
		{
			"no host in common, internet",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{"b.example.com"}, NetworkAllowSet: true},
			[]string{"a.example.com"},
			[]sandhold.Offer{process},
			map[string]any{"network": "internet"},
			want{refused: "None of the hosts in [terminal.sandbox].egress_allow_hosts is in your organization's SandHold host list"},
		},
		{
			"no host in common, no network",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{"b.example.com"}, NetworkAllowSet: true},
			[]string{"a.example.com"},
			[]sandhold.Offer{process},
			map[string]any{"network": "none"},
			want{},
		},
		{
			"org allows no hosts, internet",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, NetworkAllow: []string{}, NetworkAllowSet: true},
			nil,
			[]sandhold.Offer{process},
			map[string]any{"network": "internet"},
			want{refused: "Your organization allows SandHold boxes no hosts, so the internet tier cannot be used"},
		},
		{
			"org floor above the request, not offered",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, MinIsolation: string(vocab.ClassHWVM)},
			nil,
			[]sandhold.Offer{process},
			map[string]any{"network": "none", "min_isolation": string(vocab.ClassProcess)},
			want{refused: "Your organization's SandHold floor (hosted_sandhold.min_isolation) is hw_vm, and the node offers this machine no isolation at or above hw_vm"},
		},
		{
			"org floor above the request, offered",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, MinIsolation: string(vocab.ClassHWVM)},
			nil,
			[]sandhold.Offer{process, hwvm},
			map[string]any{"network": "none", "min_isolation": string(vocab.ClassProcess)},
			want{iso: vocab.ClassHWVM},
		},
		{
			"org floor, no request",
			config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, MinIsolation: string(vocab.ClassHWVM)},
			nil,
			[]sandhold.Offer{process, hwvm},
			map[string]any{"network": "none"},
			want{iso: vocab.ClassHWVM},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sdkNoSandHoldEnv(t)
			e := newSDKTestEnv(t)
			e.cfg.Terminal.Sandbox.SandHold.Published = tc.pub
			e.cfg.Terminal.Sandbox.EgressAllowHosts = tc.local
			sdkSaveSandHold(t, e, node, "", tc.offers...)
			tok, _ := e.mint("org-policy")
			code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, tc.body)
			if tc.want.refused != "" {
				wantRefusal(t, tc.name, code, out, 409, sdksandbox.CodeIsolationRefused)
				if msg, _ := out["message"].(string); !strings.HasPrefix(msg, tc.want.refused) || strings.Contains(msg, "..") {
					t.Errorf("message %q does not open with %q", msg, tc.want.refused)
				}
				if len(e.client.calls) != 0 || e.connects.Load() != 0 {
					t.Fatalf("a refused create reached the node: %v", e.client.calls)
				}
				if len(e.apps().Runs) != 0 {
					t.Fatalf("a refused create booked a run: %+v", e.apps().Runs)
				}
				return
			}
			if code != http.StatusCreated {
				t.Fatalf("refused: %d %v", code, out)
			}
			spec := sdkCreatedSpec(t, e)
			if !slices.Equal(spec.AllowHosts, tc.want.hosts) || spec.AllowHostsSet != tc.want.set {
				t.Errorf("allow hosts = %v (set %v), want %v (set %v)", spec.AllowHosts, spec.AllowHostsSet, tc.want.hosts, tc.want.set)
			}
			if spec.StrictNetwork != tc.want.strict {
				t.Errorf("strict network = %v, want %v", spec.StrictNetwork, tc.want.strict)
			}
			if spec.Isolation != tc.want.iso {
				t.Errorf("isolation = %q, want %q", spec.Isolation, tc.want.iso)
			}
		})
	}
}

// TestSDKSandboxOrgBoxPolicyExtend: an extension reads the row's policy
// again before it opens the connection, so an org connection whose node
// changed since the create (as the org bearer refuses on a terminal's
// keep-alive) is not extended and ends at its deadline; a box made with a
// host list has its live network read against that list, and one that can
// reach more is ended; a box with no list is not read.
func TestSDKSandboxOrgBoxPolicyExtend(t *testing.T) {
	const node = "https://node.example.com"
	process := sandhold.Offer{Tier: "shared", Class: vocab.ClassProcess, Networks: []string{"none", "internet"}}

	t.Run("org node changed since the create", func(t *testing.T) {
		sdkNoSandHoldEnv(t)
		e := newSDKTestEnv(t)
		e.cfg.Terminal.Sandbox.SandHold.Published = config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, Issuer: "https://org.example.com"}
		sdkSaveSandHold(t, e, node, "https://org.example.com", process)
		tok, _ := e.mint("org-moved")
		id := e.createBox(tok, map[string]any{"network": "none"})
		connects := e.connects.Load()

		e.cfg.Terminal.Sandbox.SandHold.Published.NodeURL = "https://other.example.com"
		code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
		wantRefusal(t, "node changed", code, out, 409, sdksandbox.CodeIsolationRefused)
		msg, _ := out["message"].(string)
		if !strings.HasPrefix(msg, "Your organization's SandHold node is https://other.example.com") || !strings.HasSuffix(msg, "This box is not extended; it ends at its deadline.") {
			t.Errorf("message %q", msg)
		}
		if e.connects.Load() != connects || slices.Contains(e.client.calls, "extend") {
			t.Fatalf("a refused extension reached the node: %v", e.client.calls)
		}
		// The box keeps running to its deadline.
		if e.liveBoxes() != 1 {
			t.Fatal("the box was ended")
		}
	})

	t.Run("wider network ends the box", func(t *testing.T) {
		sdkNoSandHoldEnv(t)
		e := newSDKTestEnv(t)
		e.cfg.Terminal.Sandbox.EgressAllowHosts = []string{"pypi.org"}
		tok, _ := e.mint("wider")
		id := e.createBox(tok, map[string]any{"network": "internet"})

		// A box that still keeps to its list is extended.
		if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{}); code != 200 {
			t.Fatalf("extend: %d %v", code, out)
		}
		e.client.mu.Lock()
		got := e.client.rechecked[id]
		e.client.mu.Unlock()
		if !slices.Equal(got, []string{"pypi.org"}) {
			t.Fatalf("rechecked against %v", got)
		}

		e.client.wider.Store(true)
		code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
		wantRefusal(t, "wider", code, out, 409, sdksandbox.CodeIsolationRefused)
		if msg, _ := out["message"].(string); !strings.HasPrefix(msg, "The box could reach more hosts than its host list, so it was ended") {
			t.Errorf("message %q", msg)
		}
		e.s.mu.Lock()
		_, held := e.s.boxes[id]
		e.s.mu.Unlock()
		if held || e.liveBoxes() != 0 {
			t.Fatal("the wider box is still held")
		}
		if r := e.onlyRun(); r.EndReason != sdkEndNetwork || r.EndedAt.IsZero() {
			t.Fatalf("run = %+v", r)
		}
	})

	t.Run("no list, no read", func(t *testing.T) {
		sdkNoSandHoldEnv(t)
		e := newSDKTestEnv(t)
		tok, _ := e.mint("nolist")
		id := e.createBox(tok, map[string]any{"network": "internet"})
		e.client.wider.Store(true)
		if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{}); code != 200 {
			t.Fatalf("extend: %d %v", code, out)
		}
		e.client.mu.Lock()
		_, read := e.client.rechecked[id]
		e.client.mu.Unlock()
		if read {
			t.Fatal("a box with no host list was read against one")
		}
	})

	// The policy narrowed since the create (lead ruling 2026-12-08): an app
	// extends with no person present, so a box made with more than the
	// policy now allows is not extended, before any node call, and ends at
	// its deadline.
	hwvm := sandhold.Offer{Tier: "vault", Class: vocab.ClassHWVM, Networks: []string{"none", "internet"}}
	pub := func(change func(p *config.TerminalSandboxSandHoldPublished)) config.TerminalSandboxSandHoldPublished {
		p := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node}
		if change != nil {
			change(&p)
		}
		return p
	}
	hosts := func(h ...string) func(p *config.TerminalSandboxSandHoldPublished) {
		return func(p *config.TerminalSandboxSandHoldPublished) { p.NetworkAllow, p.NetworkAllowSet = h, true }
	}
	internet := map[string]any{"network": "internet"}
	for _, tc := range []struct {
		name          string
		before, after config.TerminalSandboxSandHoldPublished
		local         []string
		offers        []sandhold.Offer
		body          map[string]any
		refused       string // the refusal's opening words; "" for an extension
	}{
		{
			name:    "open internet box after the org publishes a list",
			before:  pub(nil),
			after:   pub(hosts("pypi.org")),
			offers:  []sandhold.Offer{process},
			body:    internet,
			refused: "The SandHold host list in force now is pypi.org, and this box was made with no host list, so it can reach every host.",
		},
		{
			name:    "list wider than the org's narrowed list",
			before:  pub(hosts("pypi.org", "files.example.com")),
			after:   pub(hosts("pypi.org")),
			local:   []string{"pypi.org", "files.example.com"},
			offers:  []sandhold.Offer{process},
			body:    internet,
			refused: "The SandHold host list in force now is pypi.org, and does not cover files.example.com, which this box was made to reach.",
		},
		{
			// Made with files.pypi.org (the org's list under this machine's
			// *.pypi.org); the org's list now is *.pypi.org, which covers it.
			name:   "list still covered",
			before: pub(hosts("files.pypi.org")),
			after:  pub(hosts("*.pypi.org")),
			local:  []string{"*.pypi.org"},
			offers: []sandhold.Offer{process},
			body:   internet,
		},
		{
			name:    "not strict when the org now asks strict network",
			before:  pub(nil),
			after:   pub(func(p *config.TerminalSandboxSandHoldPublished) { p.NetworkStrict = true }),
			offers:  []sandhold.Offer{process},
			body:    map[string]any{"network": "none"},
			refused: "Strict network is now asked of SandHold boxes, and this box was made without it.",
		},
		{
			name:    "below a raised org floor",
			before:  pub(nil),
			after:   pub(func(p *config.TerminalSandboxSandHoldPublished) { p.MinIsolation = string(vocab.ClassHWVM) }),
			offers:  []sandhold.Offer{process, hwvm},
			body:    map[string]any{"network": "none", "min_isolation": string(vocab.ClassProcess)},
			refused: "Your organization's SandHold floor (hosted_sandhold.min_isolation) is hw_vm, above the process isolation this box was made at.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdkNoSandHoldEnv(t)
			e := newSDKTestEnv(t)
			e.cfg.Terminal.Sandbox.SandHold.Published = tc.before
			e.cfg.Terminal.Sandbox.EgressAllowHosts = tc.local
			sdkSaveSandHold(t, e, node, "", tc.offers...)
			tok, _ := e.mint("narrowed")
			id := e.createBox(tok, tc.body)
			connects := e.connects.Load()
			// Past a minute, so an extension adds minutes and reaches the
			// node when it is not refused.
			e.s.now = func() time.Time { return time.Now().Add(time.Minute) }

			e.cfg.Terminal.Sandbox.SandHold.Published = tc.after
			code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
			if tc.refused == "" {
				if code != 200 {
					t.Fatalf("extend: %d %v", code, out)
				}
				e.client.mu.Lock()
				extended := slices.Contains(e.client.calls, "extend")
				e.client.mu.Unlock()
				if !extended {
					t.Fatal("a covered box's extension did not reach the node")
				}
				return
			}
			wantRefusal(t, tc.name, code, out, 409, sdksandbox.CodeIsolationRefused)
			if msg, _ := out["message"].(string); msg != tc.refused+" This box is not extended; it ends at its deadline." {
				t.Errorf("message %q", msg)
			}
			e.client.mu.Lock()
			extended := slices.Contains(e.client.calls, "extend")
			e.client.mu.Unlock()
			if e.connects.Load() != connects || extended {
				t.Fatal("a refused extension reached the node")
			}
			e.s.mu.Lock()
			_, held := e.s.boxes[id]
			e.s.mu.Unlock()
			if !held || e.liveBoxes() != 1 {
				t.Fatal("the box was ended; it runs to its deadline")
			}
			if r := e.onlyRun(); !r.EndedAt.IsZero() {
				t.Fatalf("the run ended: %+v", r)
			}
		})
	}
}

// TestSDKSandboxSandHoldLifetimeCaps: on the SandHold row, the row's own
// lifetimes in the effective block bound an app box as they bound a
// terminal's (lead ruling 2026-12-08): the box's step is the lower of the
// app's and the row's timeout_seconds, its whole life the lower of the two
// max_lifetime_seconds. A 0 in the row's block is its default, never no
// cap. The organization's hosted_sandhold body lowers the row's lifetimes,
// so its caps bound the create's deadline and the extension's whole life.
func TestSDKSandboxSandHoldLifetimeCaps(t *testing.T) {
	for _, tc := range []struct {
		name               string
		appStep, appLife   int
		rowStep, rowLife   int
		wantStep, wantLife time.Duration
	}{
		{"defaults", 0, 0, 0, 0, 15 * time.Minute, 24 * time.Hour},
		{"app above the row's defaults", 1800, 7200, 0, 0, 15 * time.Minute, 2 * time.Hour},
		{"row below the app", 900, 86400, 300, 3600, 5 * time.Minute, time.Hour},
		{"app below the row", 300, 3600, 900, 86400, 5 * time.Minute, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSDKTestEnv(t)
			e.cfg.Terminal.Sandbox.Apps.TimeoutSeconds, e.cfg.Terminal.Sandbox.Apps.MaxLifetimeSeconds = tc.appStep, tc.appLife
			e.cfg.Terminal.Sandbox.SandHold.TimeoutSeconds, e.cfg.Terminal.Sandbox.SandHold.MaxLifetimeSeconds = tc.rowStep, tc.rowLife
			if l := sdkLimitsFor(e.cfg).life; l.Step != tc.wantStep || l.Max != tc.wantLife {
				t.Fatalf("lifetime = %s / %s, want %s / %s", l.Step, l.Max, tc.wantStep, tc.wantLife)
			}
		})
	}

	t.Run("the organization's caps bound the create and the extension", func(t *testing.T) {
		const node = "https://node.example.com"
		sdkNoSandHoldEnv(t)
		e := newSDKTestEnv(t)
		sdkSaveSandHold(t, e, node, "", sandhold.Offer{Tier: "shared", Class: vocab.ClassProcess, Networks: []string{"none", "internet"}})
		e.cfg.Terminal.Sandbox.Apps.TimeoutSeconds, e.cfg.Terminal.Sandbox.Apps.MaxLifetimeSeconds = 1800, 7200
		e.cfg.Terminal.Sandbox.SandHold.TimeoutSeconds, e.cfg.Terminal.Sandbox.SandHold.MaxLifetimeSeconds = 1800, 7200
		// The org's body, composed onto the block as the effective config
		// composes it: 10 minutes a step, 20 in all.
		body := orgcontract.SandboxManagedPolicyV1{HostedSandHold: &orgcontract.SandboxManagedSandHoldV1{NodeURL: node, MaxTimeoutSeconds: 600, MaxLifetimeSeconds: 1200}}
		if ok, why := sandboxManagedComposeSandHold(&e.cfg.Terminal.Sandbox, body, sandboxManagedEnv{}); !ok {
			t.Fatalf("the body was not composed: %s", why)
		}
		t0 := time.Now().UTC()
		e.s.now = func() time.Time { return t0 }
		tok, _ := e.mint("org-caps")
		id := e.createBox(tok, map[string]any{"ttl_seconds": 1800})
		if spec := sdkCreatedSpec(t, e); spec.TimeoutSeconds != 600 {
			t.Fatalf("created for %d seconds, want the org's 600", spec.TimeoutSeconds)
		}
		e.s.mu.Lock()
		maxDeadline := e.s.boxes[id].MaxDeadline
		e.s.boxes[id].Deadline = t0.Add(10 * time.Minute)
		e.s.mu.Unlock()
		if !maxDeadline.Equal(t0.Add(20 * time.Minute)) {
			t.Fatalf("whole life to %s, want the org's 20 minutes", maxDeadline.Sub(t0))
		}

		// Each extension asks for an hour: at 9 minutes it gets the org's
		// 10-minute step, at 18 the 2 minutes left of its 20, then none.
		for _, at := range []time.Duration{9 * time.Minute, 18 * time.Minute} {
			e.s.now = func() time.Time { return t0.Add(at) }
			if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 3600}); code != 200 {
				t.Fatalf("extend at %s: %d %v", at, code, out)
			}
		}
		e.client.mu.Lock()
		extended := slices.Clone(e.client.extended)
		e.client.mu.Unlock()
		if !slices.Equal(extended, []int{600, 120}) {
			t.Fatalf("extended by %v seconds, want [600 120]", extended)
		}
		code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 3600})
		wantRefusal(t, "past the org's whole life", code, out, 409, sdksandbox.CodeLifetimeCap)
	})
}

// sdkStoreManagedSandbox writes a managed enrolment whose grant holds
// enforce.sandbox, pins an org key and stores body as the sandbox rail's
// signed document, in a node database at dbPath: what a daemon's pull left
// for the CLI to read (cliEffectiveSandbox).
func sdkStoreManagedSandbox(t *testing.T, dbPath string, p orgcontract.SandboxManagedPolicyV1) {
	t.Helper()
	ctx := context.Background()
	database, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer func() { _ = database.Close() }()
	st := store.New(database)
	const orgID, orgURL, userID = "org-sdk-status", "https://org.example.test", "sdk-status-member"
	orgKey := orgclient.OrgKey(orgURL, orgID)
	if err := st.WriteEnrolment(ctx, store.Enrolment{OrgID: orgID, OrgName: "SDK status", OrgServerURL: orgURL, UserID: userID, Tenancy: orgcontract.TenancyManaged}); err != nil {
		t.Fatal(err)
	}
	gen, err := st.BumpEnrolmentGeneration(ctx, orgKey, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.WriteEnrolmentGrant(ctx, store.EnrolmentGrant{
		OrgKey: orgKey, Generation: gen, OrgID: orgID, OrgName: "SDK status", OrgServerURL: orgURL,
		Authority: []string{govern.AuthorityEnforceSandbox}, ConsentMode: govern.ConsentManaged,
		GrantedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOrgRoutingPolicy(ctx, store.OrgRoutingPolicyRow{
		Version: 1, Body: "{}", BodyHash: "fixture", ServerPubkey: base64.StdEncoding.EncodeToString(pub), ReceivedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	rail, ok := orgcontract.LookupManagedPullRail(sandboxManagedRail)
	if !ok {
		t.Fatal("no sandbox rail")
	}
	body := managedBody(t, p)
	expires := now.Add(time.Hour).Unix()
	doc, err := orgcontract.SignManagedPull(priv, rail, orgID, userID, 2, expires, body)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveManagedPull(ctx, store.ManagedPullCache{
		Rail: sandboxManagedRail, OrgKey: orgKey, Generation: gen, Version: 2, ExpiresAt: expires,
		BodyHash: orgcontract.ManagedPullBodyHash(body), DocJSON: string(raw), FetchedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSDKSandboxCLIStatusManaged: `observer apps sandbox status` reads the
// effective sandbox block through the real CLI loader (sdkSandboxCmdLoad,
// not stubbed), so a managed document stored in the node database that
// drops sandhold from the backends reports app boxes off for want of a
// backend; with no document stored the same config builds boxes on the
// SandHold node.
func TestSDKSandboxCLIStatusManaged(t *testing.T) {
	requireUnstampedBuild(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SANDHOLD_URL", "https://node.example.com")
	saveLookup := sandholdLookupEnv
	sandholdLookupEnv = func(name string) (string, bool) {
		if name == sandhold.EnvURL {
			return "https://node.example.com", true
		}
		return "", false
	}
	t.Cleanup(func() { sandholdLookupEnv = saveLookup })
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "observer.db")
	cfgPath := filepath.Join(dir, "config.toml")
	body := "[observer]\ndb_path = \"" + filepath.ToSlash(dbPath) + "\"\n\n" +
		"[components]\nadd = [\"" + sdkSandboxComponent + "\", \"" + sandholdComponent + "\"]\n\n" +
		"[terminal.sandbox]\nenabled = true\nbackends = [\"bwrap\", \"" + sandboxremote.VendorSandHold + "\"]\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	status := func() map[string]any {
		t.Helper()
		saveDir := sdkCmdDir
		sdkCmdDir = func() (string, error) { return dir, nil }
		t.Cleanup(func() { sdkCmdDir = saveDir })
		cmd := newAppsSandboxCmd()
		var out, errOut bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		cmd.SetArgs([]string{"status", "--config", cfgPath, "--json"})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		if err := cmd.Execute(); err != nil {
			t.Fatalf("status: %v: %s", err, errOut.String())
		}
		got := map[string]any{}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		return got
	}

	// No node database yet: the machine's own block, boxes on SandHold.
	if got := status(); got["on"] != true || got["backend"] != sandboxremote.VendorSandHold || got["backend_problem"] != nil {
		t.Fatalf("with no managed document: %v", got)
	}

	// The org's stored document keeps bwrap only.
	sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{"bwrap"}})
	got := status()
	if got["on"] != true {
		t.Fatalf("status = %v", got)
	}
	if p, _ := got["backend_problem"].(string); p == "" || got["backend"] == sandboxremote.VendorSandHold {
		t.Fatalf("app boxes are not reported off with sandhold dropped: %v", got)
	}

	// The same through the plain text.
	saveDir := sdkCmdDir
	sdkCmdDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { sdkCmdDir = saveDir })
	cmd := newAppsSandboxCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"status", "--config", cfgPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "On, but no backend:") {
		t.Fatalf("status text = %q", out.String())
	}
}
