//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxroute"
)

// fakeGatewayOrg is the organization's sandbox gateway routes in memory: it
// answers the route, mints one key per run and records renewals and
// revocations (the fake gateway of the leak test).
type fakeGatewayOrg struct {
	mu      sync.Mutex
	route   orgclient.SandboxGatewayRoute
	key     string
	minted  []orgclient.SandboxGatewayMint
	renewed []int64
	revoked []string
	mintErr error
}

func (f *fakeGatewayOrg) SandboxGatewayRoute(context.Context) (orgclient.SandboxGatewayRoute, error) {
	return f.route, nil
}

func (f *fakeGatewayOrg) MintSandboxGatewayKey(_ context.Context, req orgclient.SandboxGatewayMint) (orgclient.SandboxGatewayKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mintErr != nil {
		return orgclient.SandboxGatewayKey{}, f.mintErr
	}
	f.minted = append(f.minted, req)
	return orgclient.SandboxGatewayKey{Key: f.key, KeyID: "vk-sbx-run1", ExpiresAt: "2026-12-07T15:00:00Z", GatewayURL: f.route.GatewayURL, Upstream: "anthropic"}, nil
}

func (f *fakeGatewayOrg) RenewSandboxGatewayKey(_ context.Context, _ string, ttl int64) (string, error) {
	f.mu.Lock()
	f.renewed = append(f.renewed, ttl)
	f.mu.Unlock()
	return "", nil
}

func (f *fakeGatewayOrg) RevokeSandboxGatewayKey(_ context.Context, keyID, reason string) error {
	f.mu.Lock()
	f.revoked = append(f.revoked, keyID+":"+reason)
	f.mu.Unlock()
	return nil
}

func (f *fakeGatewayOrg) ManagedMachineIdentity(context.Context) string { return "machine-1" }

// gatewayHarness is the hosted harness on the gateway route: a row that
// holds bound credentials, a fake organization and a resolver.
func gatewayHarness(t *testing.T, org *fakeGatewayOrg, managed bool, addr string) *hostedHarness {
	t.Helper()
	hh := newHostedHarness(t, sandboxremote.VendorE2B)
	v, _ := sandboxremote.VendorFor(sandboxremote.VendorE2B)
	v.BoundCredentials = true
	hh.run.vendor = v
	hh.run.plan.Custody = "home_relay"
	hh.run.plan.Gateway = &hostedGatewayPlan{Provider: "anthropic", BaseURLEnv: "ANTHROPIC_BASE_URL", KeyEnv: "ANTHROPIC_API_KEY", ToolName: "Claude Code"}
	hh.client.createExtra = map[string]string{sandboxremote.BoundPlaceholderExtra + "ANTHROPIC_API_KEY": "sandhold-ph-0123456789abcdef0123456789abcdef"}
	oldOpen, oldResolve := hostedGatewayOpen, hostedGatewayResolve
	hostedGatewayOpen = func(context.Context) (hostedGatewayOrg, bool, func(), error) {
		return org, managed, func() {}, nil
	}
	hostedGatewayResolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(addr)}, nil
	}
	t.Cleanup(func() { hostedGatewayOpen, hostedGatewayResolve = oldOpen, oldResolve })
	return hh
}

// TestHostedGatewayKeyNeverLeaves drives a whole run on the gateway route
// against a fake organization and an in-memory sandbox vendor, and proves
// the run's key reaches exactly one place, the create's bound credential:
// never an exec's environment or argv, the run record, the ledger, the
// relay log, any file under the run's directories, or the terminal. The box
// is asked for an allow list holding the gateway host alone; the agent gets
// the gateway's base URL and the placeholder; the key is revoked at the end.
func TestHostedGatewayKeyNeverLeaves(t *testing.T) {
	const key = "sbo-vk-LEAKCANARY0123456789abcdefLEAKCANARY"
	org := &fakeGatewayOrg{key: key, route: orgclient.SandboxGatewayRoute{Offered: true, Code: "ok", GatewayURL: "https://gw.acme.example/ai", Upstreams: map[string]string{"anthropic": "anthropic"}}}
	hh := gatewayHarness(t, org, true, "203.0.113.9")
	code := make(chan int, 1)
	go func() { code <- hh.run.drive(context.Background()) }()
	waitFor(t, func() bool { hh.mu.Lock(); defer hh.mu.Unlock(); return len(hh.ptys) > 0 })
	_, _ = hh.termIn.Write([]byte("exit"))
	select {
	case <-code:
	case <-time.After(20 * time.Second):
		t.Fatal("the run did not end")
	}

	b := hh.client.boxes["box1"]
	if b == nil {
		t.Fatalf("no box; output %s", hh.out.String())
	}
	if len(b.spec.Credentials) != 1 || b.spec.Credentials[0].Value != key || b.spec.Credentials[0].Name != "ANTHROPIC_API_KEY" ||
		!slices.Equal(b.spec.Credentials[0].Hosts, []string{"gw.acme.example"}) {
		t.Fatalf("the create did not bind the key to the gateway host: %v", b.spec.Credentials)
	}
	if !slices.Equal(b.spec.AllowHosts, []string{"gw.acme.example"}) || !b.spec.AllowHostsSet || !b.spec.StrictNetwork {
		t.Errorf("allow list %v (set %v, strict %v), want the gateway host alone, asked strictly", b.spec.AllowHosts, b.spec.AllowHostsSet, b.spec.StrictNetwork)
	}
	if got := hh.run.rec.Extra[hostedRecordGatewayHost]; got != "gw.acme.example" {
		t.Errorf("the record's gateway host is %q", got)
	}
	for _, f := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(f, b.spec), key) {
			t.Errorf("the box spec prints the key with %s", f)
		}
	}
	for k, v := range b.spec.Env {
		if strings.Contains(v, key) {
			t.Errorf("create env %s carries the key", k)
		}
	}

	hh.mu.Lock()
	specs := slices.Clone(hh.specs)
	hh.mu.Unlock()
	var agent *sandboxremote.ExecSpec
	for i, sp := range specs {
		for k, v := range sp.Env {
			if strings.Contains(v, key) || strings.Contains(k, key) {
				t.Errorf("exec %v: env %s carries the key", sp.Argv, k)
			}
		}
		for _, a := range sp.Argv {
			if strings.Contains(a, key) {
				t.Errorf("exec argv %v carries the key", sp.Argv)
			}
		}
		if strings.Contains(string(sp.StdinData), key) {
			t.Errorf("exec %v: stdin carries the key", sp.Argv)
		}
		if sp.PTY {
			agent = &specs[i]
		}
	}
	if agent == nil {
		t.Fatal("no agent exec")
	}
	if got := agent.Env["ANTHROPIC_BASE_URL"]; got != "https://gw.acme.example/ai/anthropic" {
		t.Errorf("agent base URL %q", got)
	}
	if got := agent.Env["ANTHROPIC_API_KEY"]; got != "sandhold-ph-0123456789abcdef0123456789abcdef" {
		t.Errorf("agent key variable %q, want the placeholder", got)
	}
	if agent.Env[hostedModelRouteEnv] != "gateway" {
		t.Errorf("agent route env %q", agent.Env[hostedModelRouteEnv])
	}
	for _, a := range agent.Argv {
		if a == "--proxy" || strings.HasPrefix(a, "--proxy=") {
			t.Errorf("the agent was pointed at the proxy: %v", agent.Argv)
		}
	}
	for _, f := range b.files {
		if strings.Contains(string(f), key) {
			t.Error("a file sent to the box carries the key")
		}
	}

	// Nothing written on this machine for the run carries the key.
	for _, dir := range []string{hh.run.plan.ObserverDir, hh.run.h.SockDir} {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), key) {
				t.Errorf("%s carries the key", p)
			}
			return nil
		})
	}
	if strings.Contains(hh.out.String(), key) {
		t.Error("the terminal printed the key")
	}

	org.mu.Lock()
	defer org.mu.Unlock()
	if len(org.minted) != 1 || org.minted[0].RunID != "run-h1" || org.minted[0].Provider != "anthropic" || org.minted[0].TTLSeconds != 30*60+hostedGatewayKeyMargin {
		t.Errorf("minted %+v", org.minted)
	}
	if !slices.Equal(org.revoked, []string{"vk-sbx-run1:run_settled"}) {
		t.Errorf("revoked %v", org.revoked)
	}
}

// TestHostedGatewayProfileSpec: a hosted launch on the gateway route from a
// profile the launch named asks the box client for that profile
// (FromProfile) with the route's host list marked as the route's alone
// (RouteOnlyHosts), so the profile's hosts are added beside the gateway's
// rather than cut to it; with a host list in force the list is not the
// route's alone; and what the client says the list left out of the profile
// reaches the terminal.
func TestHostedGatewayProfileSpec(t *testing.T) {
	for _, tc := range []struct {
		name      string
		list      []string
		routeOnly bool
	}{
		{"the route alone", nil, true},
		{"a list in force", []string{"github.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := &fakeGatewayOrg{key: "sbo-vk-PROFILECANARY0123456789abcdefPROFILE", route: orgclient.SandboxGatewayRoute{Offered: true, Code: "ok", GatewayURL: "https://gw.acme.example/ai", Upstreams: map[string]string{"anthropic": "anthropic"}}}
			hh := gatewayHarness(t, org, true, "203.0.113.9")
			hh.run.plan.Template, hh.run.plan.FromProfile = "gh-bot", true
			if tc.list != nil {
				hh.run.plan.Tier = "internet"
				hh.run.plan.AllowHosts, hh.run.plan.AllowHostsSet = tc.list, true
			}
			const note = "The network policy in force left out the profile gh-bot's hosts pypi.org."
			hh.client.createNote = note
			// The list the create asked for once the profile was fitted:
			// recorded, and the one every keep-alive rechecks against.
			asked := []string{"github.com", "gw.acme.example"}
			hh.client.createAsked = asked
			code := make(chan int, 1)
			go func() { code <- hh.run.drive(context.Background()) }()
			waitFor(t, func() bool { hh.mu.Lock(); defer hh.mu.Unlock(); return len(hh.ptys) > 0 })
			_, _ = hh.termIn.Write([]byte("exit"))
			select {
			case <-code:
			case <-time.After(20 * time.Second):
				t.Fatal("the run did not end")
			}
			b := hh.client.boxes["box1"]
			if b == nil {
				t.Fatalf("no box; output %s", hh.out.String())
			}
			if b.spec.Template != "gh-bot" || !b.spec.FromProfile || b.spec.RouteOnlyHosts != tc.routeOnly || len(b.spec.Credentials) != 1 {
				t.Errorf("spec template %q, from profile %v, route only %v (want %v), %d credentials", b.spec.Template, b.spec.FromProfile, b.spec.RouteOnlyHosts, tc.routeOnly, len(b.spec.Credentials))
			}
			if !strings.Contains(hh.out.String(), note) {
				t.Errorf("the terminal did not say what the list left out: %s", hh.out.String())
			}
			if got := hh.run.rec.Extra[hostedRecordBoxHosts]; got != "github.com,gw.acme.example" {
				t.Errorf("the record holds the create's list %q", got)
			}
			if got, ok := hh.run.recheckHosts(); !ok || !slices.Equal(got, asked) {
				t.Errorf("a keep-alive would recheck against %v (%v), want %v", got, ok, asked)
			}
		})
	}
}

// TestHostedGatewayRefusedBeforeAnyBox walks the refusals the helper
// reaches with the organization's facts: none makes a box, mints a key or
// falls back to another route.
func TestHostedGatewayRefusedBeforeAnyBox(t *testing.T) {
	for _, tc := range []struct {
		name    string
		managed bool
		route   orgclient.SandboxGatewayRoute
		addr    string
		want    string
	}{
		{"individual machine", false, orgclient.SandboxGatewayRoute{Offered: true, GatewayURL: "https://gw.acme.example"}, "203.0.113.9", "managed"},
		{"org turned it off", true, orgclient.SandboxGatewayRoute{Offered: false, Code: "org_off", Why: "your organization has not turned the gateway route on for sandboxes"}, "203.0.113.9", "has not turned the gateway route on"},
		{"private gateway not admitted", true, orgclient.SandboxGatewayRoute{Offered: true, GatewayURL: "https://gw.internal.example"}, "10.20.0.5", "10.20.0.5/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := &fakeGatewayOrg{key: "sbo-vk-x", route: tc.route}
			hh := gatewayHarness(t, org, tc.managed, tc.addr)
			if _, err := hh.run.gatewayMint(context.Background()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal %v, want it to say %q", err, tc.want)
			}
			hh.run.gw = nil
			c := hh.run.drive(context.Background())
			if c == 0 {
				t.Fatal("the run started")
			}
			if len(hh.client.boxes) != 0 || len(org.minted) != 0 {
				t.Errorf("boxes %d minted %d", len(hh.client.boxes), len(org.minted))
			}
		})
	}
}

// TestHostedGatewayKeyRevokedWhenCreateFails: a create the vendor refuses
// revokes the minted key at once.
func TestHostedGatewayKeyRevokedWhenCreateFails(t *testing.T) {
	org := &fakeGatewayOrg{key: "sbo-vk-y", route: orgclient.SandboxGatewayRoute{Offered: true, GatewayURL: "https://gw.acme.example"}}
	hh := gatewayHarness(t, org, true, "203.0.113.9")
	hh.client.createErr = sandboxremote.ErrRefused
	if c := hh.run.drive(context.Background()); c == 0 {
		t.Fatal("the run started")
	}
	if !slices.Equal(org.revoked, []string{"vk-sbx-run1:node_requested"}) {
		t.Errorf("revoked %v", org.revoked)
	}
}

// TestHostedGatewayTTL: a run's key first lives to the box's first stop
// plus the margin (a kept-alive box's step, never its whole-life bound),
// within the organization's bounds; it is renewed as the box is extended.
func TestHostedGatewayTTL(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		plan hostedPlanFile
		want int64
	}{
		{"timeout", hostedPlanFile{TimeoutMinutes: 30}, 30*60 + hostedGatewayKeyMargin},
		{"kept-alive step", hostedPlanFile{TimeoutMinutes: 120, KeepAliveSeconds: 600, MaxLifetimeSeconds: 8 * 3600}, 600 + hostedGatewayKeyMargin},
		{"step above the timeout", hostedPlanFile{TimeoutMinutes: 5, KeepAliveSeconds: 3600}, 5*60 + hostedGatewayKeyMargin},
		{"floor", hostedPlanFile{}, 300},
		{"ceiling", hostedPlanFile{TimeoutMinutes: 48 * 60}, 24 * 3600},
	} {
		if got := hostedGatewayTTL(c.plan); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// TestHostedGatewayAdoptTakesTheKey: a held gateway run's re-adopting
// process takes its key over from the run record (the id, never the key):
// it renews it on an extension and revokes it at the run's end. A run that
// is not a gateway run is left alone.
func TestHostedGatewayAdoptTakesTheKey(t *testing.T) {
	org := &fakeGatewayOrg{}
	hh := gatewayHarness(t, org, true, "203.0.113.9")
	r := hh.run
	r.gw = nil
	r.rec.CreatedAt = time.Now()
	r.rec.Extra = map[string]string{hostedRecordModelRoute: "gateway", hostedRecordGatewayKey: "vk-sbx-held", hostedRecordGatewayHost: "gw.acme.example"}
	r.gatewayAdopt(context.Background())
	if r.gw == nil || r.gw.keyID != "vk-sbx-held" || r.gw.host != "gw.acme.example" {
		t.Fatalf("the adopter did not take the key over: %+v", r.gw)
	}
	r.gatewayRenew(context.Background(), r.rec.CreatedAt.Add(20*time.Minute))
	r.gatewayEnd(context.Background(), "run_settled")
	org.mu.Lock()
	defer org.mu.Unlock()
	if len(org.renewed) != 1 || org.renewed[0] != 20*60+hostedGatewayKeyMargin {
		t.Errorf("renewed %v", org.renewed)
	}
	if !slices.Equal(org.revoked, []string{"vk-sbx-held:run_settled"}) {
		t.Errorf("revoked %v", org.revoked)
	}

	other := gatewayHarness(t, &fakeGatewayOrg{}, true, "203.0.113.9").run
	other.gw = nil
	other.rec.Extra = map[string]string{}
	other.gatewayAdopt(context.Background())
	if other.gw != nil {
		t.Fatal("a run that is not a gateway run took a key")
	}
}

// TestHostedGatewayOrgFactsPrivateTier: `hosted route --ask-org` and the
// helper read the same facts from the organization's answer, so a gateway
// on an admitted private range is refused on a public-only isolation and
// passes on the container isolation.
func TestHostedGatewayOrgFactsPrivateTier(t *testing.T) {
	old := hostedGatewayResolve
	hostedGatewayResolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	t.Cleanup(func() { hostedGatewayResolve = old })
	route := orgclient.SandboxGatewayRoute{Offered: true, GatewayURL: "https://GW.acme.example/ai", AdmittedCIDRs: []string{"10.0.0.0/8"}}
	for _, c := range []struct {
		reach sandboxroute.Tristate
		code  string
	}{
		{sandboxroute.No, sandboxroute.CodePublicOnlyTier},
		{sandboxroute.Yes, sandboxroute.CodeOK},
	} {
		f := sandboxroute.Facts{
			Asked: sandboxroute.Gateway, NodeManaged: true, OrgOffersGateway: true, RowBoundCredentials: true,
			TierEgress: true, AllowList: sandboxroute.Yes, PrivateReach: c.reach,
			ToolName: "Claude Code", ToolBaseURLEnv: "ANTHROPIC_BASE_URL", ToolProvider: "anthropic",
		}
		if _, ok := hostedGatewayOrgFacts(context.Background(), &f, route); !ok {
			t.Fatal("the gateway address was not read")
		}
		if v := sandboxroute.Choose(f); v.GatewayCode != c.code {
			t.Errorf("reach %v: %s (%s), want %s", c.reach, v.GatewayCode, v.GatewayWhy, c.code)
		}
	}
	var f sandboxroute.Facts
	if _, ok := hostedGatewayOrgFacts(context.Background(), &f, orgclient.SandboxGatewayRoute{GatewayURL: "::bad"}); ok {
		t.Fatal("an unreadable gateway address was read")
	}
}
