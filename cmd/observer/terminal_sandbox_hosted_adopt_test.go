//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/policyfam/terminalsisolation"
	"github.com/marmutapp/superbased-observer/internal/sandboxrelayd"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/relaymux"
)

// hostedAdoptEnv registers a fake driver for provider (and E2B's key).
func hostedAdoptEnv(t *testing.T, provider string, env map[string]string) (string, *fakeBoxClient) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	obs := filepath.Join(home, ".observer")
	_ = os.MkdirAll(obs, 0o700)
	hostedTestEnv(t, env)
	c := newFakeBoxClient()
	old, had := hostedVendorRegs[provider]
	hostedVendorRegs[provider] = hostedVendorReg{vendor: provider, newClient: func(sandboxremote.Credential, string) (sandboxremote.Client, error) { return c, nil }}
	t.Cleanup(func() {
		if had {
			hostedVendorRegs[provider] = old
		} else {
			delete(hostedVendorRegs, provider)
		}
	})
	return obs, c
}

// stubAdoptSeams replaces the relay re-open, the guest PTY attach and the
// settings gate (passing).
func stubAdoptSeams(t *testing.T) (reopened, attached *int) {
	t.Helper()
	r, a := 0, 0
	oldR, oldA := hostedAdoptReopen, hostedKeptAttach
	hostedAdoptReopen = func(context.Context, string, sandboxremote.Record, sandboxremote.Vendor, sandboxremote.Client, sandboxremote.Credential, io.Writer) (func(), string) {
		r++
		return func() {}, "the capture relay is re-opened with new keys"
	}
	hostedKeptAttach = func(context.Context, *hostedRun, io.ReadWriteCloser, []byte, func(*relaymux.Host)) (int, error) {
		a++
		return 0, nil
	}
	oldG := hostedAdoptGate
	hostedAdoptGate = func(context.Context, string, sandboxremote.Record, sandboxremote.Vendor) (hostedAdoptLimits, error) {
		return hostedAdoptLimits{}, nil
	}
	t.Cleanup(func() { hostedAdoptReopen, hostedKeptAttach, hostedAdoptGate = oldR, oldA, oldG })
	return &r, &a
}

// recordAdoptOrder wraps the adoption's credential extension and relay
// re-open (as stubAdoptSeams left them) so a test reads the order they ran
// in.
func recordAdoptOrder(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var order []string
	note := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	prevC, prevR := hostedAdoptCredPrepare, hostedAdoptReopen
	hostedAdoptCredPrepare = func(observerDir string, rec sandboxremote.Record, l hostedAdoptLimits) {
		note("credential")
		if prevC != nil {
			prevC(observerDir, rec, l)
		}
	}
	hostedAdoptReopen = func(ctx context.Context, observerDir string, rec sandboxremote.Record, v sandboxremote.Vendor, c sandboxremote.Client, cred sandboxremote.Credential, out io.Writer) (func(), string) {
		note("reopen")
		return prevR(ctx, observerDir, rec, v, c, cred, out)
	}
	t.Cleanup(func() { hostedAdoptCredPrepare, hostedAdoptReopen = prevC, prevR })
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(order) }
}

// TestHostedGuestReattachHeldDark (SBX-UPD audit finding 2, orchestrator
// ruling): the Modal and Vercel rows hold GuestReattach false until REM-13 is
// checked live, so no run starts a keeper and a record saying the guest
// keeps the agent is not re-adopted.
func TestHostedGuestReattachHeldDark(t *testing.T) {
	for _, tc := range []struct {
		provider string
		env      map[string]string
	}{
		{sandboxremote.VendorModal, map[string]string{"MODAL_TOKEN_ID": "ak-fake", "MODAL_TOKEN_SECRET": "as-fake"}},
		{sandboxremote.VendorVercel, map[string]string{"VERCEL_TOKEN": "vt-fake", "VERCEL_TEAM_ID": "team_fake", "VERCEL_PROJECT_ID": "prj_fake"}},
		{sandboxremote.VendorInstaBox, map[string]string{"INSTABOX_API_KEY": "ibk-fake"}},
		{sandboxremote.VendorDaytona, map[string]string{"DAYTONA_API_KEY": "dk-fake"}},
	} {
		v, _ := sandboxremote.VendorFor(tc.provider)
		if v.GuestReattach || hostedGuestReattachOn(v) {
			t.Fatalf("%s: GuestReattach is on before REM-13", tc.provider)
		}
		obs, c := hostedAdoptEnv(t, tc.provider, tc.env)
		_, attached := stubAdoptSeams(t)
		ctx := context.Background()
		info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "g1"}})
		rec := sandboxremote.NewIntent("g1", tc.provider, v.DefaultEndpoint, "", "g1", time.Now(), time.Hour)
		rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
		rec.Extra = map[string]string{sandboxremote.ExtraGuestAttach: "1"}
		_ = hostedSaveRecord(obs, rec)
		if err := hostedAdopt(ctx, obs, "g1", strings.NewReader(""), &strings.Builder{}); err == nil || *attached != 0 {
			t.Fatalf("%s: re-adopted a run while the path is dark: %v", tc.provider, err)
		}
	}
}

// TestHostedAdoptGuestRowsBehindTheFlag (lane SBX-UPD, Modal and Vercel
// reattach, the dark path with the flag turned on): a guest PTY row's run is
// re-adopted only when its record says the guest helper keeps the agent;
// then the relay is re-opened, the PTY re-attached, the terminal says its
// scrollback is empty, and the box is deleted when the agent ends.
func TestHostedAdoptGuestRowsBehindTheFlag(t *testing.T) {
	saved := hostedGuestReattachOn
	hostedGuestReattachOn = func(v sandboxremote.Vendor) bool { return v.GuestPTY }
	t.Cleanup(func() { hostedGuestReattachOn = saved })
	for _, tc := range []struct {
		provider string
		env      map[string]string
	}{
		{sandboxremote.VendorModal, map[string]string{"MODAL_TOKEN_ID": "ak-fake", "MODAL_TOKEN_SECRET": "as-fake"}},
		{sandboxremote.VendorVercel, map[string]string{"VERCEL_TOKEN": "vt-fake", "VERCEL_TEAM_ID": "team_fake", "VERCEL_PROJECT_ID": "prj_fake"}},
		{sandboxremote.VendorInstaBox, map[string]string{"INSTABOX_API_KEY": "ibk-fake"}},
		{sandboxremote.VendorDaytona, map[string]string{"DAYTONA_API_KEY": "dk-fake"}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			v, _ := sandboxremote.VendorFor(tc.provider)
			if !hostedGuestReattachOn(v) || !v.GuestPTY || v.Reattach {
				t.Fatalf("%s: guest reattach %v, guest PTY %v, vendor reattach %v", tc.provider, hostedGuestReattachOn(v), v.GuestPTY, v.Reattach)
			}
			obs, c := hostedAdoptEnv(t, tc.provider, tc.env)
			reopened, attached := stubAdoptSeams(t)
			ctx := context.Background()
			info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "g1"}})
			rec := sandboxremote.NewIntent("g1", tc.provider, v.DefaultEndpoint, "", "g1", time.Now(), time.Hour)
			rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
			_ = hostedSaveRecord(obs, rec)
			if err := hostedAdopt(ctx, obs, "g1", strings.NewReader(""), &strings.Builder{}); err == nil || *attached != 0 {
				t.Fatalf("adopted a run with no kept PTY: %v", err)
			}
			rec.Extra = map[string]string{sandboxremote.ExtraGuestAttach: "1"}
			_ = hostedSaveRecord(obs, rec)
			if err := hostedAdopt(ctx, obs, "g1", strings.NewReader(""), &strings.Builder{}); err == nil || *attached != 0 || *reopened != 0 || c.boxes[info.ID].deleted {
				t.Fatalf("adopted a run whose keeper key is not kept: %v (reopened %d)", err, *reopened)
			}
			if err := hostedSaveKeeperKey(obs, "g1", bytes.Repeat([]byte{7}, 32)); err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			if err := hostedAdopt(ctx, obs, "g1", strings.NewReader(""), &out); err != nil {
				t.Fatal(err)
			}
			if *reopened != 1 || *attached != 1 {
				t.Fatalf("reopened %d, attached %d", *reopened, *attached)
			}
			for _, want := range []string{"scrollback before now is empty", "re-opened with new keys"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("notice %q lacks %q", out.String(), want)
				}
			}
			if !c.boxes[info.ID].deleted {
				t.Fatal("the box was not deleted when the agent ended")
			}
		})
	}
}

// TestHostedAdoptE2BReopensTheRelay: E2B adoption (native reattach) now
// re-opens the relay before it bridges the agent and says the scrollback is
// empty; it no longer says the relay is down.
func TestHostedAdoptE2BReopensTheRelay(t *testing.T) {
	obs, c := hostedAdoptEnv(t, sandboxremote.VendorE2B, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_adopt"})
	reopened, _ := stubAdoptSeams(t)
	order := recordAdoptOrder(t)
	box, home := net.Pipe()
	c.reattach = func(id, pid string) (sandboxremote.Process, error) {
		done := make(chan int, 1)
		go func() {
			_, _ = box.Write([]byte("agent says hi\n"))
			_ = box.Close()
			done <- 0
		}()
		return &pipeProcess{c: home, done: done, pid: pid}, nil
	}
	ctx := context.Background()
	info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "e1"}})
	rec := sandboxremote.NewIntent("e1", sandboxremote.VendorE2B, "https://api.e2b.app", "us-west-1", "e1", time.Now(), time.Hour)
	rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
	rec.Extra = map[string]string{"pty_pid": "42"}
	_ = hostedSaveRecord(obs, rec)
	var out strings.Builder
	if err := hostedAdopt(ctx, obs, "e1", strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if *reopened != 1 || !strings.Contains(out.String(), "re-opened with new keys") || !strings.Contains(out.String(), "scrollback before now is empty") || !strings.Contains(out.String(), "agent says hi") {
		t.Fatalf("reopened %d, out %q", *reopened, out.String())
	}
	if strings.Contains(out.String(), "relay is down") {
		t.Fatalf("the old relay-down notice is still printed: %q", out.String())
	}
	// Round 3, SHOULD 1: the run's credential record is extended before the
	// relay re-opens, whose services mint the relay token into that record
	// (an extension after it would overwrite the new token's hash).
	if got := order(); !slices.Equal(got, []string{"credential", "reopen"}) {
		t.Fatalf("the adoption ran %v, want the credential extended before the relay re-opens", got)
	}
}

// TestHostedRekeyRelayRun: re-adoption re-keys the relay record (same run
// and attribution, new secrets), rebuilds it from the hosted record when
// the old one is gone, and refuses a record that names neither.
func TestHostedRekeyRelayRun(t *testing.T) {
	obs := t.TempDir()
	// A record written before FX4: no RemoteBox, this machine's tool state
	// among its roots, a path map (FX4 fix round 2, FX4-R2).
	stateRoots := []string{"/home/dev/.claude", "/home/dev/.claude.json", "/home/dev/.claude.json.backup"}
	pm := []sandboxrelayd.PathPrefix{{Box: "/sandbox/workspace", Host: "/w"}, {Box: "/home/sandbox/.claude", Host: "/q/0"}}
	old, err := sandboxrelayd.NewRunRecord(sandboxrelayd.RunRecord{RunID: "k1", Tool: "claude-code", ProjectRoot: "/w", WorkspaceDir: "/w", Roots: append([]string{"/w", "/q/0"}, stateRoots...), PathMap: pm, Delivery: sandboxrelayd.DeliveryCopy, CopyHostPath: "/w"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sandboxrelayd.WriteRun(obs, old); err != nil {
		t.Fatal(err)
	}
	rec := sandboxremote.Record{RunID: "k1"}
	fresh, err := hostedRekeyRelayRun(obs, rec)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.RunID != "k1" || fresh.Tool != "claude-code" || fresh.ProjectRoot != "/w" {
		t.Fatalf("fresh = %+v", fresh)
	}
	if bytes.Equal(fresh.BoxSecret, old.BoxSecret) || bytes.Equal(fresh.LinkSecret, old.LinkSecret) {
		t.Fatal("the relay was not re-keyed")
	}
	// FX4-R2: the re-key marks the record remote, keeps its path map, and
	// drops this machine's tool-state roots (the run's workspace and mapped
	// hosts only).
	if !fresh.RemoteBox || !slices.Equal(fresh.PathMap, pm) || !slices.Equal(fresh.Roots, []string{"/w", "/q/0"}) {
		t.Fatalf("re-keyed record remote %v, path map %v, roots %v", fresh.RemoteBox, fresh.PathMap, fresh.Roots)
	}
	for _, s := range stateRoots {
		if slices.Contains(fresh.Roots, s) {
			t.Errorf("the re-key kept this machine's %s as a root", s)
		}
	}
	if got, err := sandboxrelayd.ReadRun(obs, "k1"); err != nil || !bytes.Equal(got.BoxSecret, fresh.BoxSecret) {
		t.Fatalf("stored record %v %v", got.RunID, err)
	}
	_ = sandboxrelayd.RemoveRun(obs, "k1")
	if _, err := hostedRekeyRelayRun(obs, rec); err == nil {
		t.Fatal("re-keyed a run whose records name no tool or workspace")
	}
	rec.Extra = map[string]string{sandboxremote.ExtraTool: "claude-code", sandboxremote.ExtraRoot: "/w"}
	if f, err := hostedRekeyRelayRun(obs, rec); err != nil || f.WorkspaceDir != "/w" || !f.RemoteBox || f.RefusalAuditRequired {
		t.Fatalf("rebuilt = %+v %v", f, err)
	}
	// Round 2, item 5: the refusal-audit floor survives a rebuilt record
	// (a floor in force now) and a re-key of a kept one (carried over).
	prevFloor := hostedRefusalAuditFloor
	t.Cleanup(func() { hostedRefusalAuditFloor = prevFloor })
	hostedRefusalAuditFloor = func() bool { return true }
	_ = sandboxrelayd.RemoveRun(obs, "k1")
	if f, err := hostedRekeyRelayRun(obs, rec); err != nil || !f.RefusalAuditRequired {
		t.Fatalf("rebuilt under the floor = %+v %v", f, err)
	}
	hostedRefusalAuditFloor = func() bool { return false }
	if f, err := hostedRekeyRelayRun(obs, rec); err != nil || !f.RefusalAuditRequired {
		t.Fatalf("re-keyed a record that required the audit = %+v %v", f, err)
	}
}

// TestHostedAdoptReopenAsksTheGuestToRekey: the real re-open re-keys the
// record, serves the run's host services and restarts the guest relay with
// --rekey; a relay that never comes up is said, never claimed; stopping
// it twice is safe and removes its relay record.
func TestHostedAdoptReopenAsksTheGuestToRekey(t *testing.T) {
	saved := hostedAdoptRelayWait
	hostedAdoptRelayWait = 300 * time.Millisecond
	t.Cleanup(func() { hostedAdoptRelayWait = saved })
	obs, c := hostedAdoptEnv(t, sandboxremote.VendorModal, map[string]string{"MODAL_TOKEN_ID": "ak-fake", "MODAL_TOKEN_SECRET": "as-fake"})
	ctx := context.Background()
	info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "rk"}})
	v, _ := sandboxremote.VendorFor(sandboxremote.VendorModal)
	rec := sandboxremote.Record{
		RunID: "rk", Provider: sandboxremote.VendorModal, VendorID: info.ID,
		Extra: map[string]string{sandboxremote.ExtraTier: "none", sandboxremote.ExtraTool: "claude-code", sandboxremote.ExtraRoot: "/w"},
	}
	stop, note := hostedAdoptReopenLinux(ctx, obs, rec, v, c, sandboxremote.Credential{}, io.Discard)
	stop()
	stop()
	if !strings.Contains(note, "not re-opened") {
		t.Fatalf("note = %q, want the relay said not re-opened", note)
	}
	rekeyed := false
	for _, call := range c.calls {
		if strings.Contains(call, relayStdioFlag) && strings.Contains(call, guestRekeyFlag) {
			rekeyed = true
		}
	}
	if !rekeyed {
		t.Fatalf("no relay exec asked for --rekey: %v", c.calls)
	}
	// The adoption's relay record goes with its host services.
	if _, err := sandboxrelayd.ReadRun(obs, "rk"); err == nil {
		t.Fatal("the adoption left its relay record behind")
	}
}

// TestHostedAdoptKeepsTheRefusalAuditFloor (round 3, MUST 1): `observer
// sandbox hosted adopt` is a CLI process, which holds no floors in memory,
// so before the fix the re-keyed relay record lost RefusalAuditRequired
// under an organization's require_refusal_audit floor. The adopt here runs
// the real gate (the config file, the floors read the way a CLI reads them),
// the real relay re-open and the real re-key; only the box, the node's
// cached floor read and the config file are stand-ins, and
// hostedRefusalAuditFloor is not replaced. The relay record the re-open
// writes must require the audit.
func TestHostedAdoptKeepsTheRefusalAuditFloor(t *testing.T) {
	// The config file below selects the Sandboxes and VMs component itself:
	// a distro that leaves it off by default (managed) still offers it.
	requireCompiled(t, sandboxComponent)
	savedWait := hostedAdoptRelayWait
	hostedAdoptRelayWait = 300 * time.Millisecond
	prevCached, prevHere := sandboxCachedIsolationSpec, policyResourceInstalledHere.Load()
	t.Cleanup(func() {
		hostedAdoptRelayWait = savedWait
		sandboxCachedIsolationSpec = prevCached
		policyResourceInstalledHere.Store(prevHere)
		isolationFloorsClear()
	})
	policyResourceInstalledHere.Store(false) // a CLI process
	isolationFloorsClear()
	sandboxCachedIsolationSpec = func(context.Context, config.Config) (terminalsisolation.PolicySpec, bool, error) {
		return terminalsisolation.PolicySpec{RequireRefusalAudit: true, Keys: []string{"require_refusal_audit"}}, true, nil
	}
	obs, c := hostedAdoptEnv(t, sandboxremote.VendorE2B, map[string]string{"E2B_API_KEY": "e2b_FAKEKEY_floor"})
	body := "[components]\nadd = [\"" + sandboxComponent + "\"]\n" +
		"[observer]\ndb_path = \"" + filepath.ToSlash(filepath.Join(obs, "o.db")) + "\"\n" +
		"[terminal.sandbox]\nenabled = true\nbackends = [\"" + sandboxremote.VendorE2B + "\"]\n"
	if err := os.WriteFile(filepath.Join(obs, "config.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	info, _ := c.Create(ctx, sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "fa"}})
	rec := sandboxremote.NewIntent("fa", sandboxremote.VendorE2B, "https://api.e2b.app", "us-west-1", "fa", time.Now(), time.Hour)
	rec.VendorID, rec.State = info.ID, sandboxremote.StateRunning
	rec.Extra = map[string]string{"pty_pid": "42", sandboxremote.ExtraTier: "none", sandboxremote.ExtraTool: "claude-code", sandboxremote.ExtraRoot: "/w"}
	if err := hostedSaveRecord(obs, rec); err != nil {
		t.Fatal(err)
	}
	if err := hostedSaveConsent(obs, sandboxremote.NewConsent(sandboxremote.ConsentFacts{Provider: rec.Provider, Endpoint: rec.Endpoint, Region: rec.Region}, "2026-12-07T00:00:00Z")); err != nil {
		t.Fatal(err)
	}
	// A floor that may be in force but cannot be read refuses the adopt
	// before any provider call, as a CLI launch is refused.
	floor := sandboxCachedIsolationSpec
	sandboxCachedIsolationSpec = func(context.Context, config.Config) (terminalsisolation.PolicySpec, bool, error) {
		return terminalsisolation.PolicySpec{}, false, errOrgFloorsUnreadable
	}
	if err := hostedAdopt(ctx, obs, "fa", strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "org_floors_unreadable") || len(c.calls) != 1 {
		t.Fatalf("adopt under an unreadable floor: %v (calls %v)", err, c.calls)
	}
	sandboxCachedIsolationSpec = floor
	// The relay record as the re-open wrote it, read when the guest relay is
	// asked to re-key (the re-open removes it again when the relay never
	// comes up, as here).
	var written []sandboxrelayd.RunRecord
	c.execs = func(_ *fakeBox, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
		if slices.Contains(spec.Argv, relayStdioFlag) && slices.Contains(spec.Argv, guestRekeyFlag) {
			if r, err := sandboxrelayd.ReadRun(obs, "fa"); err == nil {
				written = append(written, r)
			}
		}
		return newFakeProcess("", 0), nil
	}
	box, home := net.Pipe()
	c.reattach = func(_, pid string) (sandboxremote.Process, error) {
		done := make(chan int, 1)
		go func() { _ = box.Close(); done <- 0 }()
		return &pipeProcess{c: home, done: done, pid: pid}, nil
	}
	if err := hostedAdopt(ctx, obs, "fa", strings.NewReader(""), io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(written) == 0 {
		t.Fatalf("the re-open never asked the guest relay to re-key: %v", c.calls)
	}
	for _, r := range written {
		if !r.RefusalAuditRequired {
			t.Fatalf("the re-keyed relay record dropped the organization's refusal-audit floor: %+v", r)
		}
	}
}
