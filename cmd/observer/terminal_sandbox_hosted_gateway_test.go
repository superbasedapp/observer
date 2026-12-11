//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxroute"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestHostedGatewayLaunchFacts pins the launch's local judgement of the
// gateway route: off unless asked, a tool with a grounded base-URL route
// and one provider passes, a config-file-routed tool, a network install and
// a row without bound credentials are refused with the reason, and a
// refusal never falls back to another route.
func TestHostedGatewayLaunchFacts(t *testing.T) {
	base := hostedGatewayLaunch{asked: true, fallback: sandboxroute.Relay, boundCreds: true, tier: vocab.TierProxyOnly, allowList: sandboxroute.Unknown, tool: "claude-code"}
	for _, tc := range []struct {
		name  string
		edit  func(*hostedGatewayLaunch)
		route sandboxroute.Route
		code  string
	}{
		{"not asked keeps the custody's route", func(l *hostedGatewayLaunch) { l.asked = false }, sandboxroute.Relay, sandboxroute.CodeOK},
		{"asked and available", func(*hostedGatewayLaunch) {}, sandboxroute.Gateway, sandboxroute.CodeOK},
		{"config-file-routed tool", func(l *hostedGatewayLaunch) { l.tool = "codex" }, "", sandboxroute.CodeToolNoBaseURL},
		{"tool install needs the internet", func(l *hostedGatewayLaunch) { l.toolInstalls = true }, "", sandboxroute.CodeNeedsHosts},
		{"box-side clone", func(l *hostedGatewayLaunch) { l.boxClone = true }, "", sandboxroute.CodeNeedsHosts},
		{"row cannot bind a key", func(l *hostedGatewayLaunch) { l.boundCreds = false }, "", sandboxroute.CodeRowNoBinding},
		{"none tier", func(l *hostedGatewayLaunch) { l.tier = vocab.TierNone }, "", sandboxroute.CodeTierNoEgress},
		{"open network", func(l *hostedGatewayLaunch) { l.allowList = sandboxroute.No }, "", sandboxroute.CodeOpenNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := base
			tc.edit(&l)
			f, gp := hostedGatewayStaticFacts(l)
			v := sandboxroute.Choose(f)
			if v.Route != tc.route || v.GatewayCode != tc.code || v.Refused != (tc.route == "") {
				t.Fatalf("verdict %+v", v)
			}
			if tc.route == sandboxroute.Gateway && (gp.BaseURLEnv != "ANTHROPIC_BASE_URL" || gp.KeyEnv != "ANTHROPIC_API_KEY" || gp.Provider != "anthropic") {
				t.Errorf("plan %+v", gp)
			}
			if v.Refused {
				err := hostedGatewayRefusal(v)
				if dashapi.SandboxRefusalText(err) == "" || !strings.Contains(err.Error(), "cannot be used") {
					t.Errorf("refusal %v", err)
				}
			}
		})
	}
}

// TestHostedRouteGatewayOffByDefault: the shipped config asks for no
// gateway route.
func TestHostedRouteGatewayOffByDefault(t *testing.T) {
	cfg := hostedTestConfig()
	if hostedRouteGatewayAsked(cfg.Hosted.ModelRoute) {
		t.Fatal("the gateway route is asked for by default")
	}
}

// TestHostedRunNetwork is the one host list of a run's box (the SandHold
// lanes SH3 and SH4 unified): the plan's list stands with no gateway; the
// gateway route adds its host to the list in force, or is the whole list
// when none is, and always asks strictly.
func TestHostedRunNetwork(t *testing.T) {
	const gw = "gw.acme.example"
	for _, c := range []struct {
		name            string
		plan            hostedPlanFile
		host            string
		want            []string
		set, wantStrict bool
	}{
		{"no list, no gateway", hostedPlanFile{}, "", nil, false, false},
		{"a list, no gateway", hostedPlanFile{AllowHosts: []string{"pypi.org"}, AllowHostsSet: true}, "", []string{"pypi.org"}, true, false},
		{"a strict list, no gateway", hostedPlanFile{AllowHosts: []string{"pypi.org"}, AllowHostsSet: true, StrictNetwork: true}, "", []string{"pypi.org"}, true, true},
		{"the gateway alone", hostedPlanFile{}, gw, []string{gw}, true, true},
		{"the gateway added to a list", hostedPlanFile{AllowHosts: []string{"pypi.org", "*.github.com"}, AllowHostsSet: true}, gw, []string{"pypi.org", "*.github.com", gw}, true, true},
		{"the gateway already in the list", hostedPlanFile{AllowHosts: []string{gw}, AllowHostsSet: true}, gw, []string{gw}, true, true},
		{"a list not in force is not sent", hostedPlanFile{AllowHosts: []string{"pypi.org"}}, gw, []string{gw}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := slices.Clone(c.plan.AllowHosts)
			hosts, set, strict := hostedRunNetwork(c.plan, c.host)
			if !slices.Equal(hosts, c.want) || set != c.set || strict != c.wantStrict {
				t.Errorf("got %v set=%v strict=%v, want %v set=%v strict=%v", hosts, set, strict, c.want, c.set, c.wantStrict)
			}
			if !slices.Equal(c.plan.AllowHosts, before) {
				t.Errorf("the plan's list changed: %v", c.plan.AllowHosts)
			}
		})
	}
}
