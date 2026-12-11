//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// onlyRun is the one run record the store holds.
func (e *sdkTestEnv) onlyRun() sdkRunRecord {
	e.t.Helper()
	f := e.apps()
	if len(f.Runs) != 1 {
		e.t.Fatalf("runs = %d, want 1: %+v", len(f.Runs), f.Runs)
	}
	return f.Runs[0]
}

// records is the hosted teardown records on disk.
func (e *sdkTestEnv) records() []sandboxremote.Record {
	e.t.Helper()
	return hostedLoadRecords(e.dir)
}

// liveBoxes is the fake node's boxes not deleted.
func (e *sdkTestEnv) liveBoxes() int {
	e.client.mu.Lock()
	defer e.client.mu.Unlock()
	n := 0
	for _, b := range e.client.boxes {
		if !b.deleted {
			n++
		}
	}
	return n
}

// createAsync sends a create with ctx on its own goroutine.
func (e *sdkTestEnv) createAsync(ctx context.Context, tok string) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest("POST", "/api/sdk/sandbox/boxes", strings.NewReader("{}")).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, req)
		done <- rec
	}()
	return done
}

func refusalOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	s, _ := out["error"].(string)
	return s
}

// TestSDKSandboxCreateClientGone: an app that goes away while the node is
// slow to make its box does not leave the box: the create finishes on its
// own bounded context, the box is deleted, the run ends stopped and the
// record goes.
func TestSDKSandboxCreateClientGone(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("slow")
	e.client.gate, e.client.entered = make(chan struct{}), make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := e.createAsync(ctx, tok)
	<-e.client.entered
	cancel()
	close(e.client.gate)
	rec := <-done
	if rec.Code != 503 || refusalOf(t, rec) != sdksandbox.CodeUnavailable {
		t.Fatalf("create after the client left: %d %s", rec.Code, rec.Body.String())
	}
	e.s.bg.Wait()
	if n := e.liveBoxes(); n != 0 {
		t.Fatalf("%d box(es) left on the node", n)
	}
	if r := e.onlyRun(); r.EndReason != sdkEndStopped || r.EndedAt.IsZero() {
		t.Fatalf("run = %+v, want ended stopped", r)
	}
	if recs := e.records(); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
	e.s.mu.Lock()
	open := e.s.openLocked(e.onlyRun().App)
	e.s.mu.Unlock()
	if open != 0 {
		t.Fatalf("open = %d after the create ended", open)
	}
}

// TestSDKSandboxRevokeDuringCreate: a revoke cancels a create in flight;
// the app is told app_revoked and no box stays.
func TestSDKSandboxRevokeDuringCreate(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, app := e.mint("rev")
	e.client.gate, e.client.entered = make(chan struct{}), make(chan struct{}, 1)
	done := e.createAsync(context.Background(), tok)
	<-e.client.entered
	if err := sdkRevoke(e.dir, app.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.s.deleteAppBoxes(app.ID)
	rec := <-done
	if rec.Code != 403 || refusalOf(t, rec) != "app_revoked" {
		t.Fatalf("create during a revoke: %d %s", rec.Code, rec.Body.String())
	}
	e.s.bg.Wait()
	if n := e.liveBoxes(); n != 0 {
		t.Fatalf("%d box(es) left on the node", n)
	}
	if recs := e.records(); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
	if r := e.onlyRun(); r.EndedAt.IsZero() {
		t.Fatalf("run not ended: %+v", r)
	}
}

// TestSDKSandboxOrgFloors: each org floor is judged against the real row
// with the person's consent counted; a floor in force that the row meets
// lets the box through.
func TestSDKSandboxOrgFloors(t *testing.T) {
	cases := []struct {
		name   string
		floors sandboxselect.Floors
		ok     bool
	}{
		{"no floors", sandboxselect.Floors{AllowRemote: true}, true},
		{"remote forbidden", sandboxselect.Floors{AllowRemote: false}, false},
		{"backend not allowed", sandboxselect.Floors{AllowRemote: true, AllowedBackends: []string{"e2b"}}, false},
		{"backend allowed, beta accepted (a floor in force)", sandboxselect.Floors{AllowRemote: true, FloorAcceptsBeta: true, AllowedBackends: []string{sandboxremote.VendorSandHold}}, true},
		{"backend allowed, beta not accepted", sandboxselect.Floors{AllowRemote: true, AllowedBackends: []string{sandboxremote.VendorSandHold}}, false},
		{"org class above the row", sandboxselect.Floors{AllowRemote: true, FloorAcceptsBeta: true, OrgMinClass: vocab.ClassHWVM}, false},
		{"full capture required", sandboxselect.Floors{AllowRemote: true, FloorAcceptsBeta: true, RequireFullCapture: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newSDKTestEnv(t)
			tok, _ := e.mint("floors")
			e.floors = tc.floors
			code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
			if tc.ok {
				if code != http.StatusCreated {
					t.Fatalf("refused: %d %v", code, out)
				}
				return
			}
			if code == http.StatusCreated || out["error"] != sdksandbox.CodeIsolationRefused {
				t.Fatalf("got %d %v, want isolation_refused", code, out)
			}
			if len(e.client.calls) != 0 {
				t.Fatalf("a refused create reached the node: %v", e.client.calls)
			}
		})
	}

	// A host list cannot be kept by a box on the internet of a node whose
	// client asks for no list; on a row that puts the list on its boxes
	// (the SandHold row, when this build has it: sdkAppliesHostList) the
	// box is made with it. One with no network is fine either way.
	e := newSDKTestEnv(t)
	tok, _ := e.mint("egress")
	e.cfg.Terminal.Sandbox.EgressAllowHosts = []string{"pypi.org"}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"network": "internet"})
	if sdkAppliesHostList(sdkTestTarget.Backend) {
		if code != http.StatusCreated {
			t.Fatalf("internet with a host list the node keeps: %d %v", code, out)
		}
	} else {
		wantRefusal(t, "internet with a host list", code, out, 403, sdksandbox.CodeIsolationRefused)
		if msg, _ := out["message"].(string); !strings.HasPrefix(msg, "[terminal.sandbox].egress_allow_hosts is set, and") {
			t.Errorf("the host-list refusal is not one sentence: %q", msg)
		}
	}
	if code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{"network": "none"}); code != http.StatusCreated {
		t.Fatalf("no network with a host list: %d %v", code, out)
	}
}

// TestSDKSandboxRunExitAndGone: a run whose exit status was never read
// says -1; a box the node no longer has is not_found and is settled.
func TestSDKSandboxRunExitAndGone(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("exit")
	id := e.createBox(tok, map[string]any{})
	execs := e.client.execs
	e.client.execs = func(*fakeBox, sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		return nil, errors.New("the exec stream broke")
	}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
	if code != 200 {
		t.Fatalf("exec: %d %v", code, out)
	}
	res := out["result"].(map[string]any)
	if res["exit_code"] != float64(-1) || res["outcome"] != sdkOutcomeError {
		t.Fatalf("a run that never started: %v", res)
	}
	// A run whose exit status could not be read says -1 though the
	// process reported a code.
	e.client.execs = func(*fakeBox, sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		return waitFails{newFakeProcess("x", 7)}, nil
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
	if res := out["result"].(map[string]any); code != 200 || res["exit_code"] != float64(-1) || res["outcome"] != sdkOutcomeError {
		t.Fatalf("a run whose wait failed: %d %v", code, out)
	}
	e.client.execs = execs

	// Two code runs get their own files.
	for range 2 {
		if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"code": "print(1)", "runtime": "python"}); code != 200 {
			t.Fatalf("code run: %d %v", code, out)
		}
	}
	b, _ := e.client.box(id)
	e.client.mu.Lock()
	var code2 []string
	for p := range b.files {
		if strings.HasSuffix(p, "/main.py") {
			code2 = append(code2, p)
		}
	}
	e.client.mu.Unlock()
	if len(code2) != 2 {
		t.Fatalf("code files = %v, want two", code2)
	}

	// The node lost the box.
	e.client.mu.Lock()
	b.deleted = true
	e.client.mu.Unlock()
	code, out = e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
	wantRefusal(t, "exec on a gone box", code, out, 404, sdksandbox.CodeNotFound)
	e.s.mu.Lock()
	_, tracked := e.s.boxes[id]
	e.s.mu.Unlock()
	if tracked {
		t.Fatal("a gone box is still tracked")
	}
	if r := e.onlyRun(); r.EndReason != sdkEndGone {
		t.Fatalf("run = %+v, want ended gone", r)
	}
	if recs := e.records(); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
}

// waitFails is a process whose exit status cannot be read.
type waitFails struct{ *fakeProcess }

func (w waitFails) Wait(context.Context) (int, error) {
	return 7, errors.New("the exit status was lost")
}

// TestSDKSandboxReapKeepsUnconfirmed: an expired box whose delete fails
// keeps its record (it shows as a leftover and the sweep retries); the
// sweep clears it once the node deletes it.
func TestSDKSandboxReapKeepsUnconfirmed(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("reap")
	id := e.createBox(tok, map[string]any{"ttl_seconds": 60})
	boom := errors.New("node down")
	e.client.deleteErr.Store(&boom)
	base := time.Now()
	e.s.now = func() time.Time { return base.Add(2 * time.Minute) }
	e.s.reap()
	e.s.bg.Wait()
	if recs := e.records(); len(recs) != 1 {
		t.Fatalf("records = %+v, want the box's kept", recs)
	}
	if r := e.onlyRun(); !r.EndedAt.IsZero() {
		t.Fatalf("an unconfirmed delete ended the run: %+v", r)
	}
	if _, err := e.client.box(id); err != nil {
		t.Fatal("the box is gone though the delete failed")
	}
	e.client.deleteErr.Store(nil)
	e.s.sweepLeftovers(context.Background())
	if recs := e.records(); len(recs) != 0 {
		t.Fatalf("the sweep left records: %+v", recs)
	}
	if _, err := e.client.box(id); !errors.Is(err, sandboxremote.ErrNotFound) {
		t.Fatal("the sweep did not delete the box")
	}
	if r := e.onlyRun(); r.EndedAt.IsZero() {
		t.Fatalf("the sweep did not end the run: %+v", r)
	}
}

// TestSDKSandboxExtendBooksToday: an extension's minutes are booked on
// the day it is made, not the create day.
func TestSDKSandboxExtendBooksToday(t *testing.T) {
	e := newSDKTestEnv(t)
	e.cfg.Terminal.Sandbox.Apps.TimeoutSeconds = 3600
	e.cfg.Terminal.Sandbox.Apps.MaxLifetimeSeconds = 24 * 3600
	// The SandHold row's own step bounds an app box on it too.
	e.cfg.Terminal.Sandbox.SandHold.TimeoutSeconds = 3600
	day1 := time.Date(2026, 12, 7, 23, 30, 0, 0, time.UTC)
	e.s.now = func() time.Time { return day1 }
	tok, app := e.mint("days")
	id := e.createBox(tok, map[string]any{"ttl_seconds": 3600})
	// The fake node dates its deadline by the wall clock: put it on the
	// test's clock.
	e.s.mu.Lock()
	e.s.boxes[id].Deadline = day1.Add(time.Hour)
	e.s.mu.Unlock()
	day2 := day1.Add(50 * time.Minute)
	e.s.now = func() time.Time { return day2 }
	if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{"ttl_seconds": 3600}); code != 200 {
		t.Fatalf("extend: %d %v", code, out)
	}
	f := e.apps()
	d1, d2 := sandboxremote.DayOf(day1), sandboxremote.DayOf(day2)
	if f.minutesOn(app.ID, d1) == 0 || f.minutesOn(app.ID, d2) == 0 {
		t.Fatalf("minutes by day = %v, want both %s and %s", f.Minutes[app.ID], d1, d2)
	}
	if r := e.onlyRun(); r.Days[d2] == 0 {
		t.Fatalf("run days = %v", r.Days)
	}
}

// TestSDKSandboxConcurrentCreatesAtLimit: creates racing at the
// boxes-at-once limit never make more boxes than it allows.
func TestSDKSandboxConcurrentCreatesAtLimit(t *testing.T) {
	e := newSDKTestEnv(t)
	e.cfg.Terminal.Sandbox.Apps.BoxesAtOnce = 2
	tok, _ := e.mint("race")
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := e.raw("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{}, nil)
			if rec.Code == http.StatusCreated {
				mu.Lock()
				made++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if made != 2 || e.liveBoxes() != 2 {
		t.Fatalf("made %d (node %d), want 2", made, e.liveBoxes())
	}
}

// TestSDKSandboxStreamWholeCharacters: a character split across two
// writes is sent whole, and a cap never cuts one.
func TestSDKSandboxStreamWholeCharacters(t *testing.T) {
	var mu sync.Mutex
	var total int64
	var sent [][]byte
	c := &cappedOut{
		mu: &mu, name: "stdout", limit: 1 << 20, total: &total, redact: func(s string) string { return s },
		stream: func(_ string, b []byte) { sent = append(sent, b) },
	}
	word := []byte("héllo ✓")
	for _, p := range [][]byte{word[:2], word[2:9], word[9:]} {
		_, _ = c.Write(p)
	}
	c.flush()
	var joined []byte
	for _, b := range sent {
		if !utf8.Valid(b) {
			t.Fatalf("a chunk splits a character: %q", b)
		}
		joined = append(joined, b...)
	}
	if !bytes.Equal(joined, word) {
		t.Fatalf("sent %q, want %q", joined, word)
	}

	total = 0
	capped := &cappedOut{mu: &mu, name: "stdout", limit: 2, total: &total, redact: func(s string) string { return s }}
	_, _ = capped.Write([]byte("aé"))
	if got := capped.buf.String(); got != "a" || !capped.truncated {
		t.Fatalf("capped = %q (truncated %v), want \"a\"", got, capped.truncated)
	}
}

// TestSDKSandboxBackendOrder: the configured backends come first, in
// their order, then the registry's.
func TestSDKSandboxBackendOrder(t *testing.T) {
	ids := sandboxbackend.IDs()
	if len(ids) < 2 {
		t.Skip("one backend in the registry")
	}
	last := ids[len(ids)-1]
	cfg := config.Default()
	cfg.Terminal.Sandbox.Backends = []string{last, sandboxremote.VendorSandHold, last}
	rows := sdkBackendRows(cfg)
	var got []string
	for _, r := range rows {
		got = append(got, r.ID)
	}
	if got[0] != last || got[1] != sandboxremote.VendorSandHold || len(got) != len(ids) {
		t.Fatalf("order = %v", got)
	}
	if !rows[0].Listed || !rows[1].Listed || (len(rows) > 2 && rows[2].Listed) {
		t.Fatalf("listed flags wrong: %+v", rows)
	}
}

// TestSDKSandboxDashboardWiring: the routes start.go mounts are served by
// the real dashboard: an app call reaches the facility, and a browser's
// call is refused.
func TestSDKSandboxDashboardWiring(t *testing.T) {
	sdkIsolateStops(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := t.TempDir()
	database, err := db.Open(context.Background(), db.Options{Path: filepath.Join(dir, "observer.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// The facility's stop runs (and is waited for) before the temp dirs go.
	t.Cleanup(runSDKSandboxStops)
	routes := sdkSandboxRoutes(ctx, filepath.Join(dir, "config.toml"), nil)
	if len(routes) == 0 {
		t.Fatal("no routes")
	}
	srv, err := dashboard.New(dashboard.Options{DB: database, ConfigPath: filepath.Join(dir, "config.toml"), ExtraRoutes: routes})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	get := func(hdr map[string]string, host string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/sdk/sandbox/status", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer sbat1_nottoken")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		s, _ := out["error"].(string)
		return resp.StatusCode, s
	}
	// The facility answers with its own envelope (it is off in this
	// config): the route is mounted behind the dashboard.
	if code, errCode := get(nil, "127.0.0.1:8080"); errCode != sdksandbox.CodeSandboxOff {
		t.Fatalf("the route is not mounted: %d %q", code, errCode)
	}
	// A browser's call is refused by the facility's own gate before any
	// token is looked at (the Host allow-list wraps the listener, not
	// Handler, and has its own tests).
	if code, errCode := get(map[string]string{"Origin": "https://evil.example"}, "127.0.0.1:8080"); code != http.StatusForbidden || errCode != sdksandbox.CodeBrowserRefused {
		t.Fatalf("a browser's call got %d %q", code, errCode)
	}
}

// TestSDKSandboxCreateNeedsRecord: a teardown record that cannot be
// written stops the create before the node is called, so no box exists
// that the sweep could not find.
func TestSDKSandboxCreateNeedsRecord(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("norec")
	runs := hostedRunsDir(e.dir)
	if err := os.RemoveAll(runs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runs, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "no record", code, out, 503, sdksandbox.CodeUnavailable)
	for _, c := range e.client.calls {
		if c == "create" {
			t.Fatal("the node was asked to create a box with no record")
		}
	}
	if r := e.onlyRun(); r.EndReason != sdkEndFailed {
		t.Fatalf("run = %+v", r)
	}
}

// sdkIsolateStops gives a test the process's stop list and stop clock to
// itself. It lives here, not in sdk_sandbox_r4_test.go, because that file
// carries sbo_omit_terminals_sandbox_sandhold and this one does not.
func sdkIsolateStops(t *testing.T) {
	t.Helper()
	sdkStops.mu.Lock()
	saved, savedLeft := sdkStops.fns, sdkStops.left
	sdkStops.fns, sdkStops.left = nil, nil
	sdkStops.mu.Unlock()
	t.Cleanup(func() {
		sdkStops.mu.Lock()
		sdkStops.fns, sdkStops.left = saved, savedLeft
		sdkStops.mu.Unlock()
	})
}

// errSDKLedgerReadOnly ends sdkReserved's ledger change without a write.
var errSDKLedgerReadOnly = errors.New("read only")

// sdkReserved is the hosted ledger's reservation for run label, read
// without writing the ledger.
func sdkReserved(t *testing.T, dir, label string) int {
	t.Helper()
	n := -1
	err := hostedUpdateLedger(dir, time.Now(), func(l *sandboxremote.Ledger) error {
		n = l.Reserved(label)
		return errSDKLedgerReadOnly
	})
	if !errors.Is(err, errSDKLedgerReadOnly) {
		t.Fatalf("read the ledger: %v", err)
	}
	return n
}

// TestSDKSandboxExtendRefusedKeepsBox: an extension the node refuses
// without a wider network (sandboxremote.ErrRefused alone: what the
// SandHold client answers for a network word it does not know, or for a
// wider box whose delete failed) answers backend_error and keeps the box:
// still tracked with its deadline, its run open and its record kept, the
// app's minutes and the hosted ledger back at the old deadline's. It ends
// at its deadline.
func TestSDKSandboxExtendRefusedKeepsBox(t *testing.T) {
	e := newSDKTestEnv(t)
	t0 := time.Now().UTC()
	e.s.now = func() time.Time { return t0 }
	tok, _ := e.mint("refused")
	id := e.createBox(tok, map[string]any{})
	deadline := t0.Add(15 * time.Minute)
	e.s.mu.Lock()
	// The fake node dates its deadline by the wall clock: put it on the
	// test's clock.
	e.s.boxes[id].Deadline = deadline
	label := e.s.boxes[id].RunLabel
	e.s.mu.Unlock()
	run := e.onlyRun()
	if got := sdkReserved(t, e.dir, label); got != 15 {
		t.Fatalf("reserved at the create = %d, want 15", got)
	}

	e.client.extendErr = fmt.Errorf("%w: the node says sandbox %s has a network mode %q this version of Observer does not know", sandboxremote.ErrRefused, id, "mesh")
	e.s.now = func() time.Time { return t0.Add(5 * time.Minute) }
	code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
	wantRefusal(t, "refused extension", code, out, http.StatusBadGateway, sdksandbox.CodeBackendError)
	e.client.mu.Lock()
	reached := slices.Contains(e.client.calls, "extend")
	e.client.mu.Unlock()
	if !reached {
		t.Fatal("the extension never reached the node")
	}
	e.s.mu.Lock()
	b, held := e.s.boxes[id]
	var got time.Time
	if held {
		got = b.Deadline
	}
	e.s.mu.Unlock()
	if !held || !got.Equal(deadline) {
		t.Fatalf("the box is not kept at its deadline: held %v, deadline %s", held, got)
	}
	if e.liveBoxes() != 1 {
		t.Fatal("the box was deleted")
	}
	if r := e.onlyRun(); !r.EndedAt.IsZero() || r.Minutes != run.Minutes || !r.Deadline.Equal(run.Deadline) {
		t.Fatalf("run = %+v, want it open as before %+v", r, run)
	}
	if recs := e.records(); len(recs) != 1 {
		t.Fatalf("records = %d, want the box's kept", len(recs))
	}
	if got := sdkReserved(t, e.dir, label); got != 15 {
		t.Fatalf("reserved after the refusal = %d, want the old 15", got)
	}
}

// TestSDKSandboxClearRecordStopped: once the sweep's context has ended (the
// stop began), clearing a record makes no node call, even through a client
// that does not end its calls with their context, and keeps the record and
// the run for the next start.
func TestSDKSandboxClearRecordStopped(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("stopped-sweep")
	e.createBox(tok, map[string]any{})
	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	conn, err := e.s.connect(sdkTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.client.mu.Lock()
	before := len(e.client.calls)
	e.client.mu.Unlock()
	if e.s.clearRecord(ctx, conn, recs[0]) {
		t.Fatal("a record was cleared after the stop began")
	}
	e.client.mu.Lock()
	after := len(e.client.calls)
	e.client.mu.Unlock()
	if after != before {
		t.Fatal("the node was called after the stop began")
	}
	if len(e.records()) != 1 || e.liveBoxes() != 1 {
		t.Fatal("the record or the box is gone")
	}
	if r := e.onlyRun(); !r.EndedAt.IsZero() {
		t.Fatalf("the run ended: %+v", r)
	}
}

// TestSDKSandboxExtendRules: each row of sdkExtendRules, walked on the box
// as made against the row's policy in force; a row with no coverage rule
// covers no host.
func TestSDKSandboxExtendRules(t *testing.T) {
	exact := func(hosts, allowed []string) []string {
		var out []string
		for _, h := range hosts {
			if !slices.Contains(allowed, h) {
				out = append(out, h)
			}
		}
		return out
	}
	list := func(h ...string) hostedBoxPolicy { return hostedBoxPolicy{AllowHosts: h, AllowHostsSet: true} }
	inet := func(h ...string) sdkBox {
		return sdkBox{Tier: vocab.TierInternet, AllowHosts: h, AllowHostsSet: h != nil, Class: vocab.ClassProcess}
	}
	cases := []struct {
		name    string
		box     sdkBox
		pol     hostedBoxPolicy
		outside func(hosts, allowed []string) []string
		want    string // a part of the reason; "" for none
	}{
		{"no policy", inet(), hostedBoxPolicy{}, exact, ""},
		{"list in force, box on network none", sdkBox{Tier: vocab.TierNone, Class: vocab.ClassProcess}, list("pypi.org"), exact, ""},
		{"list in force, box with no list", inet(), list("pypi.org"), exact, "made with no host list"},
		{"list covers the box", inet("pypi.org"), list("pypi.org", "example.com"), exact, ""},
		{"list does not cover the box", inet("pypi.org", "example.com"), list("pypi.org"), exact, "does not cover example.com,"},
		{"no coverage rule", inet("pypi.org"), list("pypi.org"), nil, "does not cover pypi.org,"},
		{"strict, box strict", sdkBox{StrictNetwork: true, Class: vocab.ClassProcess}, hostedBoxPolicy{StrictNetwork: true}, exact, ""},
		{"strict, box not strict", sdkBox{Class: vocab.ClassProcess}, hostedBoxPolicy{StrictNetwork: true}, exact, "Strict network is now asked"},
		{"floor met", sdkBox{Class: vocab.ClassHWVM}, hostedBoxPolicy{MinIsolation: string(vocab.ClassContainer)}, exact, ""},
		{"floor above the box", sdkBox{Class: vocab.ClassProcess}, hostedBoxPolicy{MinIsolation: string(vocab.ClassHWVM), FloorFrom: "the floor"}, exact, "floor is hw_vm, above the process isolation"},
		{"floor, class the node chose", sdkBox{}, hostedBoxPolicy{MinIsolation: string(vocab.ClassContainer)}, exact, "isolation floor in force now is container, and this box was made at the isolation the node chose"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why := sdkExtendRefusal(sdkExtendFacts{box: tc.box, pol: tc.pol, name: "SandHold", outside: tc.outside})
			if tc.want == "" {
				if why != "" {
					t.Fatalf("refused: %q", why)
				}
				return
			}
			if !strings.Contains(sdksandbox.Sentence(why), tc.want) {
				t.Fatalf("reason %q, want %q in it", why, tc.want)
			}
		})
	}
}

// TestSDKSandboxStopCancelsSweep: a stop that begins while a tick's sweep
// waits on a node does not wait behind it: the stop begins at the signal
// on its own goroutine and cancels the sweep's calls, so the daemon's stop
// ends well inside its window. The record the sweep could not clear stays
// for the next start.
func TestSDKSandboxStopCancelsSweep(t *testing.T) {
	sdkIsolateStops(t)
	old := newSDKTestEnv(t)
	tok, _ := old.mint("left")
	old.createBox(tok, map[string]any{})
	// The old daemon is gone without a stop: its box is a leftover.
	old.s.unbeat()

	next := newSDKTestEnv(t)
	next.dir, next.client = old.dir, old.client
	next.s = newSDKSandbox("", old.dir, nil)
	t.Cleanup(next.s.bg.Wait)
	next.s.load, next.s.floors, next.s.connect = old.s.load, old.s.floors, old.s.connect
	next.client.deleteHang.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	next.s.start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for next.client.deleting.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the sweep never reached the node")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	start := time.Now()
	// The stop begins at the signal, with nobody calling it: `observer
	// start` waits for it only once every component has returned.
	for !next.s.isStopping() {
		if time.Since(start) > 3*time.Second {
			t.Fatal("the stop did not begin at the signal while the sweep ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	runSDKSandboxStops()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the stop waited %s behind the sweep", took)
	}
	for next.client.deleting.Load() != 0 {
		if time.Since(start) > 3*time.Second {
			t.Fatal("the sweep's delete was not cancelled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if recs := old.records(); len(recs) != 1 {
		t.Fatalf("records = %+v, want the leftover kept", recs)
	}
	if r := old.onlyRun(); !r.EndedAt.IsZero() {
		t.Fatalf("an uncleared leftover's run ended: %+v", r)
	}
}

// TestSDKSandboxStopBudget: each delete of a graceful stop is bounded by
// sdkStopWait or the time left in the daemon's stop window less
// sdkStopReserve and sdkStopGrace, whichever is lower, so the stop's whole
// wait (the budget plus sdkStopGrace) leaves sdkStopReserve of the window;
// with no time left no node is called and the box stays for the next
// start's sweep.
func TestSDKSandboxStopBudget(t *testing.T) {
	sdkIsolateStops(t)
	saveWait := sdkStopWait
	t.Cleanup(func() { sdkStopWait = saveWait })
	sdkStopWait = 15 * time.Second
	for _, tc := range []struct {
		left time.Duration
		want time.Duration
	}{
		{30 * time.Second, 15 * time.Second},
		{20 * time.Second, 20*time.Second - sdkStopReserve - sdkStopGrace},
		{12 * time.Second, 12*time.Second - sdkStopReserve - sdkStopGrace},
		{sdkStopReserve + sdkStopGrace, 0},
		{time.Second, time.Second - sdkStopReserve - sdkStopGrace},
	} {
		setSDKSandboxStopClock(func() time.Duration { return tc.left })
		got := sdkStopBudget()
		if got != tc.want {
			t.Errorf("left %s: budget %s, want %s", tc.left, got, tc.want)
		}
		if got > 0 && got+sdkStopGrace > tc.left-sdkStopReserve {
			t.Errorf("left %s: the stop may wait %s, past the %s reserve", tc.left, got+sdkStopGrace, sdkStopReserve)
		}
	}
	setSDKSandboxStopClock(nil)
	if got := sdkStopBudget(); got != sdkStopWait {
		t.Errorf("no clock: budget %s", got)
	}

	t.Run("little left", func(t *testing.T) {
		sdkIsolateStops(t)
		sdkStopWait = 10 * time.Second
		setSDKSandboxStopClock(func() time.Duration { return sdkStopReserve + sdkStopGrace + 200*time.Millisecond })
		e := newSDKTestEnv(t)
		tok, _ := e.mint("late")
		e.createBox(tok, map[string]any{})
		e.client.deleteHang.Store(true)
		ctx, cancel := context.WithCancel(context.Background())
		e.s.start(ctx)
		cancel()
		start := time.Now()
		runSDKSandboxStops()
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("the stop took %s past what was left", took)
		}
		if recs := e.records(); len(recs) != 1 {
			t.Fatalf("records = %d, want the box kept for the sweep", len(recs))
		}
	})

	t.Run("none left", func(t *testing.T) {
		sdkIsolateStops(t)
		setSDKSandboxStopClock(func() time.Duration { return sdkStopReserve + sdkStopGrace })
		e := newSDKTestEnv(t)
		tok, _ := e.mint("none")
		e.createBox(tok, map[string]any{})
		ctx, cancel := context.WithCancel(context.Background())
		e.s.start(ctx)
		cancel()
		runSDKSandboxStops()
		if slices.Contains(e.client.calls, "delete") {
			t.Fatalf("the node was called with no time left: %v", e.client.calls)
		}
		if recs := e.records(); len(recs) != 1 {
			t.Fatalf("records = %d, want the box kept for the sweep", len(recs))
		}
		if r := e.onlyRun(); !r.EndedAt.IsZero() {
			t.Fatalf("the kept box's run ended: %+v", r)
		}
		if _, err := os.Stat(sdkBeatPath(e.dir, e.s.instance)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the beat file stays: %v", err)
		}
	})
}

// TestSDKSandboxNoBeatAfterStop: once the stop has begun no beat is
// written, so a create that passed its booking just before the stop does
// not leave a beat after the stop removed it: the create is refused as the
// daemon stopping, before any node call.
func TestSDKSandboxNoBeatAfterStop(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("late-beat")
	// The stop has begun (its first step) and has not yet set stopping.
	e.s.stopCancel()
	code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	wantRefusal(t, "create as the stop begins", code, out, 503, sdksandbox.CodeUnavailable)
	if msg, _ := out["message"].(string); !strings.Contains(msg, "stopping") {
		t.Errorf("message %q", msg)
	}
	if _, err := os.Stat(sdkBeatPath(e.dir, e.s.instance)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a beat was written after the stop began: %v", err)
	}
	if len(e.client.calls) != 0 {
		t.Fatalf("the node was called: %v", e.client.calls)
	}
	if r := e.onlyRun(); r.EndReason != sdkEndFailed {
		t.Fatalf("run = %+v", r)
	}
	if err := e.s.beat(); !errors.Is(err, errSDKStopping) {
		t.Fatalf("beat after the stop = %v", err)
	}
}

// TestSDKSandboxStatusSwitchedOff: with the machine's sandbox switch off in
// the effective block, the app's status says so (sandbox_off, the words a
// create is refused with); with it on the key is absent.
func TestSDKSandboxStatusSwitchedOff(t *testing.T) {
	e := newSDKTestEnv(t)
	tok, _ := e.mint("off")
	code, out := e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	if _, ok := out["sandbox_off"]; ok {
		t.Fatalf("sandbox_off with the switch on: %v", out)
	}
	e.cfg.Terminal.Sandbox.Enabled = false
	code, out = e.do("GET", "/api/sdk/sandbox/status", tok, nil)
	if code != 200 || out["sandbox_off"] != sdksandbox.SwitchedOff().Message {
		t.Fatalf("status with the switch off: %d %v", code, out)
	}
	code, out = e.do("POST", "/api/sdk/sandbox/boxes", tok, map[string]any{})
	if code == http.StatusCreated || out["message"] != sdksandbox.SwitchedOff().Message {
		t.Fatalf("create with the switch off: %d %v", code, out)
	}
}
