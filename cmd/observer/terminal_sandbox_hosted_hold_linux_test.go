//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/relaymux"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	"github.com/marmutapp/superbased-observer/internal/termsession"
)

// The reattach review of 2026-12-07: the tests of its eight items.

// TestHostedClassifyAttach is the attach-end table (item 1): a lost attach
// is never the agent's end, and only an attach that never reached the
// keeper counts as not started.
func TestHostedClassifyAttach(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  hostedAttachResult
		want hostedAttachEnd
	}{
		{"the agent's status", hostedAttachResult{code: 3}, hostedAttachAgentExited},
		{"the agent's zero", hostedAttachResult{}, hostedAttachAgentExited},
		{"the exec or handshake failed", hostedAttachResult{code: 1, err: fmt.Errorf("upload: %w", errHostedAttachNotStarted)}, hostedAttachNotStarted},
		{"the attach verb failed before it dialed", hostedAttachResult{code: sandboxHelperFailCode}, hostedAttachNotStarted},
		{"the stream was cut", hostedAttachResult{code: 1, err: errors.New("websocket closed")}, hostedAttachLost},
		{"the attach verb lost the keeper", hostedAttachResult{code: guestAttachLostCode}, hostedAttachLost},
	} {
		if got := hostedClassifyAttach(tc.res); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	for code, want := range map[int]int{0: 0, 7: 7, guestAttachLostCode: 1, sandboxHelperFailCode: 1} {
		if got := guestAttachAgentCode(code); got != want {
			t.Errorf("the agent's own exit %d reads as %d, want %d", code, got, want)
		}
	}
	if !hostedAttachCodeLost(guestAttachLostCode) || !hostedAttachCodeLost(sandboxHelperFailCode) || hostedAttachCodeLost(1) {
		t.Error("hostedAttachCodeLost misreads a status")
	}
}

// TestGuestAttachReplacedIsLost: an attach another attach replaced ends
// with the lost status, not the agent's.
func TestGuestAttachReplacedIsLost(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	_, _, sock := startKeeper(t, secret)
	ctx := context.Background()
	first, err := dialAttach(ctx, sock, "run-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- bridgeAttach(first, struct {
			io.Reader
			io.Writer
		}{pr, io.Discard}, nil, done)
	}()
	// The keeper makes the first the client only after its OK; let it.
	time.Sleep(100 * time.Millisecond)
	second, err := dialAttach(ctx, sock, "run-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.c.Close() })
	select {
	case got := <-codeCh:
		if got != guestAttachLostCode {
			t.Fatalf("a replaced attach ended %d, want %d", got, guestAttachLostCode)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the replaced attach never ended")
	}
}

// TestHostedKeptFirstAttachLostIsReattached (item 8): a first attach the
// keeper took and then lost is re-attached, never answered by starting the
// agent a second time on the box's own terminal; one that never reached
// the keeper falls back to it. The resize reader ends with the run.
func TestHostedKeptFirstAttachLostIsReattached(t *testing.T) {
	r, _, out := keptTestRun(t)
	resized := make(chan struct{})
	r.t.resized = resized
	stubKept(t, func([]string, []byte) error { return nil }, func(n int, term io.ReadWriteCloser, _ []byte) (int, error) {
		if n == 1 {
			return 1, errors.New("websocket closed")
		}
		_, _ = term.Write([]byte("done"))
		return 0, nil
	})
	code, err := r.runKeptByExec(context.Background(), []string{"claude"})
	if err != nil || code != 0 || !r.agentExited {
		t.Fatalf("code %d err %v exited %v; out %q", code, err, r.agentExited, out.String())
	}
	if strings.Contains(out.String(), "has no reattach") || !strings.Contains(out.String(), "re-attaching this terminal") {
		t.Fatalf("a lost first attach started the agent again: %q", out.String())
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case resized <- struct{}{}:
		t.Fatal("the resize reader outlived the run")
	case <-time.After(100 * time.Millisecond):
	}

	r, c, out := keptTestRun(t)
	c.execs = func(*fakeBox, sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		return newFakeProcess("", 0), nil
	}
	stubKept(t, func([]string, []byte) error { return nil }, func(int, io.ReadWriteCloser, []byte) (int, error) {
		return 1, fmt.Errorf("the PTY handshake: %w", errHostedAttachNotStarted)
	})
	_, _ = r.runKeptByExec(context.Background(), []string{"claude"})
	if !strings.Contains(out.String(), "has no reattach") {
		t.Fatalf("an attach that never reached the keeper did not fall back: %q", out.String())
	}
}

// TestHostedClaimAdopt (item 1): a claim makes the adopter the run's live
// helper, so a second adopt and a plain delete are refused while it runs;
// the release gives the run up only while it is still the claimer's.
func TestHostedClaimAdopt(t *testing.T) {
	obs := t.TempDir()
	rec := sandboxremote.Record{RunID: "run-c", Provider: sandboxremote.VendorE2B, VendorID: "b1", State: sandboxremote.StateRunning}
	if err := hostedSaveRecord(obs, rec); err != nil {
		t.Fatal(err)
	}
	alive := map[string]bool{}
	old := hostedHelperAlive
	hostedHelperAlive = func(pid string) bool { return alive[pid] }
	t.Cleanup(func() { hostedHelperAlive = old })

	got, release, err := hostedClaimAdopt(obs, "run-c", 111)
	if err != nil || got.Extra[hostedHelperPIDKey] != "111" {
		t.Fatalf("claim: %+v %v", got.Extra, err)
	}
	alive["111"] = true
	if _, _, err := hostedClaimAdopt(obs, "run-c", 222); err == nil {
		t.Fatal("a second adopt claimed a run another adopter holds")
	}
	if err := hostedDeleteRun(context.Background(), obs, "run-c", false, io.Discard); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("a delete without --force ended an adopted run: %v", err)
	}
	release()
	alive["111"] = false
	if r, _ := hostedFindRecord(obs, "run-c"); r.Extra[hostedHelperPIDKey] != "" {
		t.Fatalf("the release left the claim: %+v", r.Extra)
	}
	_, release2, err := hostedClaimAdopt(obs, "run-c", 333)
	if err != nil {
		t.Fatal(err)
	}
	release() // the first claimer's release again: not its run any more
	if r, _ := hostedFindRecord(obs, "run-c"); r.Extra[hostedHelperPIDKey] != "333" {
		t.Fatalf("an old release dropped another's claim: %+v", r.Extra)
	}
	release2()
	if _, _, err := hostedClaimAdopt(obs, "run-none", 1); err == nil {
		t.Fatal("claimed a run with no record")
	}
}

// adoptExtendClient is a fake box client that extends (and fails deletes
// when asked).
type adoptExtendClient struct {
	*fakeBoxClient
	asks      []int
	deleteErr error
}

func (c *adoptExtendClient) Extend(_ context.Context, _ string, seconds int) (time.Time, error) {
	c.asks = append(c.asks, seconds)
	return time.Now().Add(time.Duration(seconds) * time.Second), nil
}

func (c *adoptExtendClient) Delete(ctx context.Context, id string) error {
	if c.deleteErr != nil {
		return c.deleteErr
	}
	return c.fakeBoxClient.Delete(ctx, id)
}

// adoptKeptRun is a kept run's records, saved for a re-adoption: a kept
// plan (kept alive), the keeper key, a stop time an hour out.
func adoptKeptRun(t *testing.T) (*hostedRun, *adoptExtendClient) {
	t.Helper()
	r, fc, _ := keptTestRun(t)
	obs := r.plan.ObserverDir
	if err := hostedSaveKeeperKey(obs, "run-k", bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	r.rec.SecretFiles = append(r.rec.SecretFiles, hostedKeeperKeyPath(obs, "run-k"))
	r.rec.Extra = map[string]string{sandboxremote.ExtraGuestAttach: "1"}
	r.rec.Deadline = time.Now().Add(time.Hour)
	r.plan.KeepAliveSeconds, r.plan.MaxLifetimeSeconds = 600, 86400
	r.start = time.Now()
	r.saveKeptState()
	if err := hostedSaveRecord(obs, r.rec); err != nil {
		t.Fatal(err)
	}
	fc.execs = func(*fakeBox, sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		return newFakeProcess("", 0), nil
	}
	return r, &adoptExtendClient{fakeBoxClient: fc}
}

// stubAdoptTerm hands the re-adoption a terminal with its own stop channel.
func stubAdoptTerm(t *testing.T, out io.Writer) chan string {
	t.Helper()
	stopped := make(chan string, 1)
	old := hostedAdoptTermFor
	hostedAdoptTermFor = func(a hostedAdoptment) (hostedTerm, func()) {
		return hostedTerm{in: strings.NewReader(""), out: out, stopped: stopped, size: func() (uint16, uint16) { return 24, 80 }}, func() {}
	}
	t.Cleanup(func() { hostedAdoptTermFor = old })
	return stopped
}

// TestHostedAdoptLostAttachKeepsTheBox (item 1): an attach that is lost, or
// never reached the keeper, is an error and leaves the box and its record
// as they were; it is never read as the agent's end.
func TestHostedAdoptLostAttachKeepsTheBox(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		err  error
	}{
		{"lost status", guestAttachLostCode, nil},
		{"the attach verb failed", sandboxHelperFailCode, nil},
		{"not started", 1, fmt.Errorf("exec: %w", errHostedAttachNotStarted)},
		{"cut", 1, errors.New("websocket closed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := adoptKeptRun(t)
			var out bytes.Buffer
			stubAdoptTerm(t, &out)
			stubKept(t, func([]string, []byte) error { return nil }, func(int, io.ReadWriteCloser, []byte) (int, error) { return tc.code, tc.err })
			err := hostedAdoptAndEndLinux(context.Background(), hostedAdoptment{
				observerDir: r.plan.ObserverDir, rec: r.rec, v: r.vendor, c: c, in: strings.NewReader(""), out: &out,
				guest: true, stopRelay: func() {},
			})
			if err == nil {
				t.Fatalf("a %s attach ended the run; out %q", tc.name, out.String())
			}
			if _, gerr := c.box(r.rec.VendorID); gerr != nil {
				t.Fatal("the box was deleted")
			}
			if _, rerr := hostedFindRecord(r.plan.ObserverDir, "run-k"); rerr != nil {
				t.Fatal("the record was removed")
			}
		})
	}
}

// TestHostedAdoptStopEndsOrHolds (items 4, 2 and 5): a stop of the adopted
// terminal ends the run and deletes its box; a stop a daemon exit marked
// holds it again, its relay record kept and the box extended once; a
// delete that fails is an error (item 8).
func TestHostedAdoptStopEndsOrHolds(t *testing.T) {
	for _, tc := range []string{"closed", "daemon exit", "delete fails"} {
		t.Run(tc, func(t *testing.T) {
			r, c := adoptKeptRun(t)
			if tc == "delete fails" {
				c.deleteErr = errors.New("the provider said no")
			}
			oldHold := hostedKeptHoldOnStop
			hostedKeptHoldOnStop = func(*hostedRun) bool { return tc == "daemon exit" }
			t.Cleanup(func() {
				hostedKeptHoldOnStop = oldHold
				sandboxRelayKeptRuns.Delete("run-k")
			})
			var out bytes.Buffer
			stopped := stubAdoptTerm(t, &out)
			old := hostedKeptAttach
			hostedKeptAttach = func(ctx context.Context, _ *hostedRun, _ io.ReadWriteCloser, _ []byte, _ func(*relaymux.Host)) (int, error) {
				stopped <- "SIGHUP"
				<-ctx.Done()
				return 1, ctx.Err()
			}
			t.Cleanup(func() { hostedKeptAttach = old })
			relayStops := 0
			err := hostedAdoptAndEndLinux(context.Background(), hostedAdoptment{
				observerDir: r.plan.ObserverDir, rec: r.rec, v: r.vendor, c: c, in: strings.NewReader(""), out: &out,
				guest: true, stopRelay: func() { relayStops++ },
			})
			_, gerr := c.box(r.rec.VendorID)
			_, kept := sandboxRelayKeptRuns.Load("run-k")
			switch tc {
			case "closed":
				if err != nil || gerr == nil || relayStops != 1 || kept {
					t.Fatalf("err %v, box live %v, relay stops %d, kept %v; out %q", err, gerr == nil, relayStops, kept, out.String())
				}
			case "daemon exit":
				if err != nil || gerr != nil || relayStops != 0 || !kept || len(c.asks) != 1 {
					t.Fatalf("err %v, box gone %v, relay stops %d, kept %v, extensions %v; out %q", err, gerr, relayStops, kept, c.asks, out.String())
				}
				if !strings.Contains(out.String(), "is kept with the agent running") {
					t.Fatalf("out %q", out.String())
				}
			case "delete fails":
				if err == nil || !strings.Contains(err.Error(), "was not deleted") {
					t.Fatalf("a failed delete was not an error: %v", err)
				}
			}
		})
	}
}

// TestHostedAdoptNativeStopDeletesTheBox (item 4): a stop of an adopted
// native-reattach run's terminal ends the run and deletes its box, rather
// than leaving it billed until its stop time.
func TestHostedAdoptNativeStopDeletesTheBox(t *testing.T) {
	obs, c := hostedAdoptEnv(t, sandboxremote.VendorE2B, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_adopt"})
	stubAdoptSeams(t)
	box, home := net.Pipe()
	t.Cleanup(func() { _ = box.Close() })
	c.reattach = func(_, pid string) (sandboxremote.Process, error) {
		return &pipeProcess{c: home, done: make(chan int), pid: pid}, nil
	}
	var out bytes.Buffer
	stopped := stubAdoptTerm(t, &out)
	ctx := context.Background()
	info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "e1"}})
	rec := sandboxremote.NewIntent("e1", sandboxremote.VendorE2B, "https://api.e2b.app", "us-west-1", "e1", time.Now(), time.Hour)
	rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
	rec.Extra = map[string]string{"pty_pid": "42"}
	_ = hostedSaveRecord(obs, rec)
	stopped <- "SIGHUP"
	if err := hostedAdopt(ctx, obs, "e1", strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := c.box(info.ID); err == nil {
		t.Fatalf("the box outlived its closed terminal; out %q", out.String())
	}
}

// TestHostedAdoptNativeCutStreamKeepsTheBox: a native-reattach stream that is
// cut before the agent's status is an error and leaves the box; the agent's
// own end deletes it.
func TestHostedAdoptNativeCutStreamKeepsTheBox(t *testing.T) {
	for _, cut := range []bool{true, false} {
		obs, c := hostedAdoptEnv(t, sandboxremote.VendorE2B, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_adopt"})
		stubAdoptSeams(t)
		box, home := net.Pipe()
		p := &pipeProcess{c: home, done: make(chan int, 1), pid: "42"}
		if cut {
			p.failWait = errors.New("the stream was cut near e2b_FAKEKEY_adopt")
		}
		p.done <- 0
		c.reattach = func(string, string) (sandboxremote.Process, error) { return p, nil }
		var out bytes.Buffer
		stubAdoptTerm(t, &out)
		ctx := context.Background()
		info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "e1"}})
		rec := sandboxremote.NewIntent("e1", sandboxremote.VendorE2B, "https://api.e2b.app", "us-west-1", "e1", time.Now(), time.Hour)
		rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
		rec.Extra = map[string]string{"pty_pid": "42"}
		_ = hostedSaveRecord(obs, rec)
		_ = box.Close()
		err := hostedAdopt(ctx, obs, "e1", strings.NewReader(""), &out)
		_, gerr := c.box(info.ID)
		if cut && (err == nil || !strings.Contains(err.Error(), "the attach was lost") || strings.Contains(err.Error(), "FAKEKEY") || gerr != nil) {
			t.Fatalf("a cut stream: err %v, box %v", err, gerr)
		}
		if !cut && (err != nil || gerr == nil) {
			t.Fatalf("the agent's end: err %v, box gone %v", err, gerr != nil)
		}
	}
}

// TestHostedKeptDeadRunHold (item 2): the daemon's prune keeps the relay
// record of a running box a guest keeper holds, before its stop time, and
// of no other run.
func TestHostedKeptDeadRunHold(t *testing.T) {
	obs := t.TempDir()
	now := time.Now()
	guest := map[string]string{sandboxremote.ExtraGuestAttach: "1"}
	for _, rec := range []sandboxremote.Record{
		{RunID: "run-held", Provider: "sandhold", VendorID: "b1", State: sandboxremote.StateRunning, Deadline: now.Add(time.Hour), Extra: guest},
		{RunID: "run-nodl", Provider: "sandhold", VendorID: "b2", State: sandboxremote.StateRunning, Extra: guest},
		{RunID: "run-past", Provider: "sandhold", VendorID: "b3", State: sandboxremote.StateRunning, Deadline: now.Add(-time.Minute), Extra: guest},
		{RunID: "run-plain", Provider: sandboxremote.VendorE2B, VendorID: "b4", State: sandboxremote.StateRunning, Deadline: now.Add(time.Hour)},
		{RunID: "run-gone", Provider: "sandhold", VendorID: "b5", State: sandboxremote.StateGone, Deadline: now.Add(time.Hour), Extra: guest},
	} {
		if err := hostedSaveRecord(obs, rec); err != nil {
			t.Fatal(err)
		}
	}
	for run, want := range map[string]bool{"run-held": true, "run-nodl": true, "run-past": false, "run-plain": false, "run-gone": false, "run-none": false, "../x": false} {
		if got := hostedKeptDeadRunHold(obs, run); got != want {
			t.Errorf("%s held %v, want %v", run, got, want)
		}
	}
	if !sandboxDeadRunHeld(obs, "run-held") || sandboxDeadRunHeld(obs, "run-plain") {
		t.Error("the composite hold does not carry the hosted rule")
	}
}

// TestHostedAdoptCheck (item 6): a re-adoption is judged against the
// settings in force now, as a launch is, and returns the limits in force.
func TestHostedAdoptCheck(t *testing.T) {
	// The configs below select the Sandboxes and VMs component themselves:
	// a distro that leaves it off by default (managed) still offers it.
	requireCompiled(t, sandboxComponent)
	obs := t.TempDir()
	v, _ := sandboxremote.VendorFor(sandboxremote.VendorE2B)
	old, had := hostedVendorRegs[v.ID]
	reg := old
	reg.component = ""
	hostedVendorRegs[v.ID] = reg
	t.Cleanup(func() {
		if had {
			hostedVendorRegs[v.ID] = old
		} else {
			delete(hostedVendorRegs, v.ID)
		}
	})
	rec := sandboxremote.Record{RunID: "run-g", Provider: v.ID, Endpoint: "https://api.e2b.app", Region: "us-west-1"}
	consent := func(endpoint string) {
		if err := hostedSaveConsent(obs, sandboxremote.NewConsent(sandboxremote.ConsentFacts{Provider: v.ID, Endpoint: endpoint, Region: rec.Region}, "2026-12-07T00:00:00Z")); err != nil {
			t.Fatal(err)
		}
	}
	cfgOn := config.Default()
	cfgOn.Components = config.ComponentsConfig{Add: []string{sandboxComponent}}
	cfgOn.Terminal.Sandbox = hostedTestConfig(sandboxbackend.BackendE2B)
	cfgOff := cfgOn
	cfgOff.Terminal.Sandbox.Enabled = false
	floors := func(f sandboxselect.Floors, err error) func(context.Context, config.Config) (sandboxselect.Floors, error) {
		return func(context.Context, config.Config) (sandboxselect.Floors, error) { return f, err }
	}
	anyBackend := floors(sandboxselect.Floors{}, nil)
	for _, tc := range []struct {
		name    string
		cfg     config.Config
		consent string // "" none
		floors  func(context.Context, config.Config) (sandboxselect.Floors, error)
		ok      bool
	}{
		{"in force", cfgOn, rec.Endpoint, anyBackend, true},
		{"allowed by name", cfgOn, rec.Endpoint, floors(sandboxselect.Floors{AllowedBackends: []string{v.ID}}, nil), true},
		{"sandboxed terminals off", cfgOff, rec.Endpoint, anyBackend, false},
		{"no consent", cfgOn, "", anyBackend, false},
		{"consent for another endpoint", cfgOn, "https://elsewhere.example", anyBackend, false},
		{"the floors cannot be read", cfgOn, rec.Endpoint, floors(sandboxselect.Floors{}, errors.New("db closed")), false},
		{"no backend allowed", cfgOn, rec.Endpoint, floors(sandboxselect.Floors{AllowedBackends: []string{}}, nil), false},
		{"another backend allowed", cfgOn, rec.Endpoint, floors(sandboxselect.Floors{AllowedBackends: []string{"bwrap"}}, nil), false},
	} {
		_ = hostedRevokeConsent(obs, v.ID)
		if tc.consent != "" {
			consent(tc.consent)
		}
		l, err := hostedAdoptCheck(context.Background(), obs, tc.cfg, rec, v, tc.floors)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, errHostedAdoptRefused)) || (err == nil && !l.set) {
			t.Errorf("%s: limits %+v err %v", tc.name, l, err)
		}
	}
}

// TestHostedAdoptLimitsOnlyLower (item 6): the limits in force at a
// re-adoption lower the kept plan's, never raise them; keep-alive limits
// apply only to a kept-alive plan.
func TestHostedAdoptLimitsOnlyLower(t *testing.T) {
	for _, tc := range []struct {
		name       string
		l          hostedAdoptLimits
		plan, want [3]int // keep-alive, max lifetime, daily minutes
	}{
		{"unset", hostedAdoptLimits{keepAliveSeconds: 1}, [3]int{600, 86400, 0}, [3]int{600, 86400, 0}},
		{"lowered", hostedAdoptLimits{set: true, keepAliveSeconds: 60, maxLifetimeSeconds: 3600, dailyBoxMinutes: 100}, [3]int{600, 86400, 0}, [3]int{60, 3600, 100}},
		{"higher is ignored", hostedAdoptLimits{set: true, keepAliveSeconds: 900, maxLifetimeSeconds: 90000, dailyBoxMinutes: 500}, [3]int{600, 86400, 100}, [3]int{600, 86400, 100}},
		{"not kept alive", hostedAdoptLimits{set: true, keepAliveSeconds: 60, maxLifetimeSeconds: 3600, dailyBoxMinutes: 100}, [3]int{0, 0, 0}, [3]int{0, 0, 100}},
		{"zero leaves it", hostedAdoptLimits{set: true}, [3]int{600, 86400, 100}, [3]int{600, 86400, 100}},
	} {
		p := hostedPlanFile{KeepAliveSeconds: tc.plan[0], MaxLifetimeSeconds: tc.plan[1], DailyBoxMinutes: tc.plan[2]}
		tc.l.apply(&p)
		if got := [3]int{p.KeepAliveSeconds, p.MaxLifetimeSeconds, p.DailyBoxMinutes}; got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestHostedAdoptTerminalGetsTheTeardownGrace (item 4): the dashboard's
// "Re-attach in a terminal" runs `observer sandbox hosted adopt`, whose
// teardown runs when its terminal closes, so it gets the helper's grace;
// any other setup command keeps the default.
func TestHostedAdoptTerminalGetsTheTeardownGrace(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	want, _ := hostedKillGrace([]string{"/o", hostedHostVerb})
	sp := &specCapturingSpawner{}
	mgr := termsession.NewManager(termsession.Options{Spawner: sp})
	t.Cleanup(mgr.Shutdown)
	adapter := &launchManagerAdapter{mgr: mgr}
	for i, argv := range [][]string{{"/o", "sandbox", "hosted", "adopt", "run-x"}, {"bash", "-lc", "true"}} {
		if _, err := adapter.CreateSetup(dashapi.SetupSpec{Argv: argv, Label: fmt.Sprintf("setup:%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if len(sp.specs) != 2 {
		t.Fatalf("spawned %d setup specs, want 2", len(sp.specs))
	}
	if sp.specs[0].KillGrace != want || sp.specs[1].KillGrace != 0 {
		t.Fatalf("graces %v / %v, want %v / 0", sp.specs[0].KillGrace, sp.specs[1].KillGrace, want)
	}
}

// fakeExitMux is a host mux end for hostedKeptAttachEnd: done closed or not,
// and the agent's exit frame carried or not.
type fakeExitMux struct {
	done   chan struct{}
	code   int
	exited bool
}

func (m fakeExitMux) Done() <-chan struct{}  { return m.done }
func (m fakeExitMux) AgentExit() (int, bool) { return m.code, m.exited }

// TestHostedKeptAttachEnd (round 2, item 3): the agent's end is read only
// from the authenticated exit frame; the attach process's own exit status
// (which a process in the box can forge by exiting) never ends the run.
func TestHostedKeptAttachEnd(t *testing.T) {
	prev := hostedAttachExitWait
	hostedAttachExitWait = 10 * time.Millisecond
	t.Cleanup(func() { hostedAttachExitWait = prev })
	closed := make(chan struct{})
	close(closed)
	lost := errors.New("stream cut")
	for _, tc := range []struct {
		name    string
		mux     fakeExitMux
		code    int
		err     error
		want    int
		wantErr bool
	}{
		{"the exit frame gives the agent's code", fakeExitMux{done: closed, code: 3, exited: true}, 0, nil, 3, false},
		{"the frame wins over a cut stream", fakeExitMux{done: closed, code: 0, exited: true}, -1, lost, 0, false},
		{"no frame and a clean exit 0 is lost", fakeExitMux{done: closed}, 0, nil, guestAttachLostCode, false},
		{"no frame and an agent-like code is lost", fakeExitMux{done: closed}, 7, nil, guestAttachLostCode, false},
		{"no frame and the helper failure stays", fakeExitMux{done: closed}, sandboxHelperFailCode, nil, sandboxHelperFailCode, false},
		{"no frame and an error is lost with it", fakeExitMux{done: make(chan struct{})}, -1, lost, guestAttachLostCode, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hostedKeptAttachEnd(context.Background(), tc.mux, tc.code, tc.err)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("hostedKeptAttachEnd = %d, %v; want %d, err %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
	// A stop cancels the attach's context: the end is read at once, not
	// after the full wait for a mux that is still open (round 3 note).
	hostedAttachExitWait = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	began := time.Now()
	got, err := hostedKeptAttachEnd(ctx, fakeExitMux{done: make(chan struct{})}, -1, context.Canceled)
	if took := time.Since(began); took > time.Second {
		t.Errorf("a cancelled attach waited %v for the mux", took)
	}
	if got != guestAttachLostCode || err == nil {
		t.Errorf("a cancelled attach = %d, %v; want a lost attach with its error", got, err)
	}
}
