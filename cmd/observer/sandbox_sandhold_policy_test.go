//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestSandholdPolicyFor walks the row's launch policy (IP-5): one case per
// rule, then the host list, strictness and floor it asks for.
func TestSandholdPolicyFor(t *testing.T) {
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://sandhold.example.com", Issuer: "https://org.example.com"}
	orgConn := &sandhold.Connection{URL: pub.NodeURL, OrgIssuer: pub.Issuer}
	elsewhere := &sandhold.Connection{URL: "https://typed.example.com", OrgIssuer: pub.Issuer}
	required := func(p *config.TerminalSandboxSandHoldPublished) { p.RequireOrgConnection = true }
	with := func(f func(p *config.TerminalSandboxSandHoldPublished)) config.TerminalSandboxSandHoldPublished {
		p := pub
		f(&p)
		return p
	}
	cases := []struct {
		name    string
		f       sandholdPolicyFacts
		want    hostedBoxPolicy
		refused string
	}{
		{"nothing set asks nothing", sandholdPolicyFacts{}, hostedBoxPolicy{}, ""},
		{"local list only", sandholdPolicyFacts{local: []string{"pypi.org"}}, hostedBoxPolicy{AllowHosts: []string{"pypi.org"}, AllowHostsSet: true}, ""},
		{"local list in mixed case", sandholdPolicyFacts{local: []string{"PyPI.org"}}, hostedBoxPolicy{AllowHosts: []string{"pypi.org"}, AllowHostsSet: true}, ""},
		{"local IP literal", sandholdPolicyFacts{local: []string{"203.0.113.7"}}, hostedBoxPolicy{}, "cannot be asked of a SandHold node"},
		{"no body: the org list is ignored", sandholdPolicyFacts{pub: config.TerminalSandboxSandHoldPublished{NetworkAllow: []string{"a.example.com"}, NetworkAllowSet: true}}, hostedBoxPolicy{}, ""},
		{"org list narrows local", sandholdPolicyFacts{local: []string{"pypi.org", "*.github.com"}, pub: with(func(p *config.TerminalSandboxSandHoldPublished) {
			p.NetworkAllow, p.NetworkAllowSet, p.NetworkStrict = []string{"api.github.com", "npmjs.org"}, true, true
		}), conn: orgConn, source: sandboxremote.SourceMinted}, hostedBoxPolicy{AllowHosts: []string{"api.github.com"}, AllowHostsSet: true, StrictNetwork: true}, ""},
		{"org empty list, none tier: no hosts asked", sandholdPolicyFacts{tier: vocab.TierNone, pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.NetworkAllowSet = true })}, hostedBoxPolicy{AllowHosts: []string{}, AllowHostsSet: true}, ""},
		{"org empty list, internet tier: refused", sandholdPolicyFacts{tier: vocab.TierInternet, pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.NetworkAllowSet = true })}, hostedBoxPolicy{}, "allows SandHold boxes no hosts"},
		{"no host in common, internet tier: refused", sandholdPolicyFacts{tier: vocab.TierInternet, local: []string{"pypi.org"}, pub: with(func(p *config.TerminalSandboxSandHoldPublished) {
			p.NetworkAllow, p.NetworkAllowSet = []string{"npmjs.org"}, true
		})}, hostedBoxPolicy{}, "none of the hosts"},
		{"local list, internet tier", sandholdPolicyFacts{tier: vocab.TierInternet, local: []string{"pypi.org"}}, hostedBoxPolicy{AllowHosts: []string{"pypi.org"}, AllowHostsSet: true}, ""},
		{"org floor", sandholdPolicyFacts{pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.MinIsolation = "hw_vm" })}, hostedBoxPolicy{MinIsolation: "hw_vm", FloorFrom: sandholdOrgFloorFrom}, ""},
		{"org connection required, a key", sandholdPolicyFacts{pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.RequireOrgConnection = true }), source: sandboxremote.SourceKeystore}, hostedBoxPolicy{}, "requires the org connection"},
		{"org connection required, CI key", sandholdPolicyFacts{pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.RequireOrgConnection = true }), source: sandboxremote.SourceEnv}, hostedBoxPolicy{}, sandhold.EnvKey},
		{"org connection required, org connection", sandholdPolicyFacts{pub: with(required), conn: orgConn, source: sandboxremote.SourceMinted}, hostedBoxPolicy{}, ""},
		{"org connection required, org connection to another node", sandholdPolicyFacts{pub: with(required), conn: elsewhere, source: sandboxremote.SourceMinted}, hostedBoxPolicy{}, "org connection is to https://typed.example.com"},
		{"org node changed", sandholdPolicyFacts{pub: with(func(p *config.TerminalSandboxSandHoldPublished) { p.NodeURL = "https://new.example.com" }), conn: orgConn, source: sandboxremote.SourceMinted}, hostedBoxPolicy{}, "node is https://new.example.com"},
		{"typed node while another is published", sandholdPolicyFacts{pub: pub, conn: elsewhere, source: sandboxremote.SourceMinted}, hostedBoxPolicy{}, "connect again"},
		{"a bad local entry", sandholdPolicyFacts{local: []string{"10.0.0.1:443"}}, hostedBoxPolicy{}, "cannot be asked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := sandholdPolicyFor(c.f)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("err %v, want %q", err, c.refused)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %+v %v, want %+v", got, err, c.want)
			}
		})
	}
}

// TestHostedOrgFloorWording: the org's floor raises the launch's floor and
// a choice below it names the org's setting, not the local key.
func TestHostedOrgFloorWording(t *testing.T) {
	floor, from := hostedStrongerFloor("container", hostedBoxPolicy{MinIsolation: "hw_vm", FloorFrom: sandholdOrgFloorFrom})
	if floor != "hw_vm" || from != sandholdOrgFloorFrom {
		t.Fatalf("floor %q from %q", floor, from)
	}
	if f, w := hostedStrongerFloor("hw_vm", hostedBoxPolicy{MinIsolation: "container", FloorFrom: "x"}); f != "hw_vm" || w != "" {
		t.Fatalf("a weaker policy floor lowered it: %q %q", f, w)
	}
	_, err := hostedIsolationFor(hostedIsolationAsk{asked: "container", floor: floor, floorFrom: from, several: true})
	if err == nil || !strings.Contains(err.Error(), "hosted_sandhold.min_isolation") {
		t.Fatalf("refusal %v", err)
	}
}

// TestSandboxManagedComposeSandHold: the field is data and narrowing only.
func TestSandboxManagedComposeSandHold(t *testing.T) {
	local := config.Default().Terminal.Sandbox
	local.SandHold.TimeoutSeconds, local.SandHold.MaxLifetimeSeconds = 3600, 7*86400
	allow := []string{"pypi.org"}
	p := orgcontract.SandboxManagedPolicyV1{Schema: orgcontract.SandboxManagedSchema, HostedSandHold: &orgcontract.SandboxManagedSandHoldV1{
		NodeURL: "https://sandhold.example.com/", Issuer: "https://org.example.com", MinIsolation: "hw_vm",
		NetworkAllow: &allow, NetworkStrict: true, MaxTimeoutSeconds: 900, MaxLifetimeSeconds: 86400, RequireOrgConnection: true,
	}}
	got, refused := composeSandboxManaged(local, p, sandboxManagedEnv{})
	if len(refused) != 0 {
		t.Fatalf("refused %+v", refused)
	}
	pub := got.SandHold.Published
	if !pub.Offered || pub.NodeURL != "https://sandhold.example.com" || !pub.NetworkAllowSet || pub.NetworkAllow[0] != "pypi.org" || !pub.RequireOrgConnection || pub.MinIsolation != "hw_vm" {
		t.Fatalf("published %+v", pub)
	}
	if got.SandHold.EffectiveTimeoutSeconds() != 900 || got.SandHold.EffectiveMaxLifetimeSeconds() != 86400 {
		t.Fatalf("limits %d %d", got.SandHold.EffectiveTimeoutSeconds(), got.SandHold.EffectiveMaxLifetimeSeconds())
	}
	if len(got.Backends) != len(local.Backends) || got.Enabled != local.Enabled {
		t.Fatal("the field changed the backends or the switch")
	}
	// A cap above the node's own value never raises it.
	p.HostedSandHold.MaxTimeoutSeconds = 7200
	got, _ = composeSandboxManaged(local, p, sandboxManagedEnv{})
	if got.SandHold.EffectiveTimeoutSeconds() != 3600 {
		t.Fatalf("raised the timeout to %d", got.SandHold.EffectiveTimeoutSeconds())
	}
}
