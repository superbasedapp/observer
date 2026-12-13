package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// agentRouteCaller names every request's caller an AI agent's process, the
// way the terminal host's launch caller names one.
func agentRouteCaller(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
	return dashapi.InitiatorAgent, ""
}

// The person's confirm header and cookie that a hosted sandbox write reads
// (hostedConfirmHeader, hostedConfirmCookie), spelled out here because the
// file that names them is compiled out of a build without the sandbox
// component; guard_person_routes_confirm_test.go pins them to the real ones.
const (
	personConfirmHeader = "X-Observer-Confirm" //nolint:gosec // G101: a header name
	personConfirmCookie = "sb_remote_confirm"
)

// personOnlyProbe is one set of dashboard routes built with a caller, as
// `observer start` builds it (webDashboardRoutes lists the same sets).
type personOnlyProbe struct {
	name   string
	routes func(t *testing.T, configPath string) []dashapi.ExtraRoute
}

// personOnlyProbes are the route sets whose writes refuse an AI agent's
// request before anything else (personOnly, the telemetry card's person
// wrapper, the SDK app sandbox's dashGate with agentRefused). A build-tagged
// file adds the sets an omit build leaves out.
var personOnlyProbes = []personOnlyProbe{
	{"cli twin routes (personOnly)", func(_ *testing.T, cfg string) []dashapi.ExtraRoute {
		return cliTwinDashboardRoutes(cliTwinEnv{ConfigPath: cfg, Caller: agentRouteCaller})
	}},
	{"telemetry card (person)", func(*testing.T, string) []dashapi.ExtraRoute {
		return telemetryDashboardRoutes(agentRouteCaller)
	}},
}

// personOnlyExpected are routes the probes must find refusing an agent when
// their set mounts them (GRD-5 named the first four; the notice route came
// with the telemetry notice). It keeps the probe from passing vacuously: a
// route here that is mounted but no longer answers an agent's request with
// agent_initiated fails.
var personOnlyExpected = map[string]bool{
	"POST /api/terminal/sandbox/sandhold/key":            true,
	"POST /api/cloud-session/repo/init":                  true,
	"POST /api/cloud-session/repo/remove":                true,
	"POST /api/terminal/sandbox/oci/devcontainer/accept": true,
	"POST /api/telemetry/notice/shown":                   true,
	"POST /api/telemetry/consent":                        true,
	"POST /api/telemetry/link/new":                       true,
	"POST /api/telemetry/link/join":                      true,
}

// TestPersonOnlyRoutesAreGuarded is GRD-5: a dashboard route that refuses an
// AI agent's request (403 agent_initiated: personOnly, the telemetry card's
// person wrapper, agentRefused) is a person's call, so the guard must stop an
// agent's shell sending it too, with an R-165 guardGrantRoutes row: the route
// tells an agent apart only by the terminal host's caller attribution, which
// a process the host did not start (a curl from a hook, a detached child)
// does not carry. Each route set is built with a caller that names every
// request an agent's, and every write route is sent one request; each that
// answers agent_initiated must be R-165's for curl.
func TestPersonOnlyRoutesAreGuarded(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	cfg := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The sandbox routes' component is off by default in the published
	// editions, and an inactive component's route answers 404 before its
	// person check; the probe node turns it on where this build offers it.
	if buildOffers("terminals.sandbox") {
		appendSelectionIfInactive(t, cfg, "terminals.sandbox")
	}
	mounted := map[string]bool{}
	// notInBuild are the routes of a component this build does not offer
	// (the minimal edition leaves terminals.sandbox out): the component gate
	// answers every caller component_not_installed before the person check,
	// so the route has no refusal to find.
	notInBuild := map[string]bool{}
	var found []string
	for _, p := range personOnlyProbes {
		for _, r := range p.routes(t, cfg) {
			mounted[r.Pattern] = true
			method, path, ok := strings.Cut(r.Pattern, " ")
			if !ok || method == http.MethodGet {
				continue
			}
			path = routePlaceholder.ReplaceAllString(path, "x")
			req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(personConfirmHeader, "t")
			req.AddCookie(&http.Cookie{Name: personConfirmCookie, Value: "t"})
			rec := httptest.NewRecorder()
			r.Handler(rec, req)
			if rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "agent_initiated") {
				found = append(found, r.Pattern)
			}
			var refusal struct{ Code, Detail string }
			if rec.Code == http.StatusNotFound && json.Unmarshal(rec.Body.Bytes(), &refusal) == nil &&
				refusal.Code == "component_not_installed" && !buildOffers(refusal.Detail) {
				notInBuild[r.Pattern] = true
			}
		}
	}
	sort.Strings(found)
	seen := map[string]bool{}
	for _, pattern := range found {
		seen[pattern] = true
		method, path, _ := strings.Cut(pattern, " ")
		path = routePlaceholder.ReplaceAllString(path, "x")
		// The body is one the guard cannot read (a file), so a row narrowed
		// to the bodies that write (nudge-scan's apply) counts: the route
		// has a row, and its narrowing is that row's reasoned choice.
		curl := `curl -X ` + method + ` -H 'Content-Type: application/json' -H 'X-Observer-Confirm: t' http://127.0.0.1:8821` + path + ` -d @body.json`
		if rule, decision := guardVerdict(t, curl); rule != "R-165" || decision != policy.DecisionDeny {
			t.Errorf("%s refuses an AI agent's request (a person's call), but the guard answers %s/%v for an agent's curl to it: add a guardGrantRoutes row in internal/policy/rules_selfapproval.go", pattern, rule, decision)
		}
	}
	for pattern := range personOnlyExpected {
		if mounted[pattern] && !notInBuild[pattern] && !seen[pattern] {
			t.Errorf("%s is mounted but did not refuse an agent's request: the probe no longer reaches its refusal", pattern)
		}
	}
	if len(found) < 5 {
		t.Fatalf("only %d person-only routes found (%v); the probe would be vacuous", len(found), found)
	}
	t.Logf("%d person-only routes: %v", len(found), found)
}
