package main

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// guardRank orders the enforce-mode guard's decisions: what passes, what
// asks, what denies.
func guardRank(rule string, d policy.Decision) int {
	switch {
	case rule == "":
		return 0
	case d == policy.DecisionDeny:
		return 2
	case d == policy.DecisionAsk:
		return 1
	}
	return 0
}

// guardStrictest is the strictest enforce-mode verdict over lines.
func guardStrictest(t *testing.T, lines ...string) (rank int, rule, line string) {
	t.Helper()
	for _, l := range lines {
		r, d := guardVerdict(t, l)
		if k := guardRank(r, d); k > rank || line == "" {
			rank, rule, line = k, r, l
		}
	}
	return rank, rule, line
}

// guardTwinRouteExempt are the route and verb pairs ("<served pattern> |
// <verb>") where the dashboard route may be less guarded than the CLI verb
// the parity tables pair it with, each with the reason.
var guardTwinRouteExempt = map[string]string{
	// The verb row denies only --accept-terms (GRD-S3) and reads the probe's
	// unknown --yes deny-biased; the route runs `observer cloud login` with
	// no --accept-terms (dashapi.CloudAccountSeams.StartLogin), the form
	// the row leaves open.
	"/api/cloud/login | cloud login": "runs `cloud login` without --accept-terms, which the verb row leaves open",
	// The parity table names `connect` for the whole connect card. Only
	// /api/connect/start connects (guarded); these three read its progress,
	// read the connection sentence, or stop the run the person started (not
	// the CLI `observer connect cancel`, which connects to a team named
	// cancel and is denied).
	"/api/connect/cancel | connect":   "stops the connect run in flight (connectFlow.stop); it connects nothing",
	"/api/connect/progress | connect": "GET only: the connect run's progress",
	"/api/connect/status | connect":   "a read of this machine's connection sentence (handleConnectStatus writes nothing)",
	// Pinned in internal/policy (rules_selfapproval_settings_test.go, lane
	// note docs/audits/sdk-use-key-2026-11-25.md): the route's DELETE signs
	// only this machine out, which never widens where data goes; the verb
	// is denied because its --all reaches every machine.
	"/api/sdk/credential | sdk sign-out": "the DELETE revokes this machine's key only; the verb is denied for its --all (pinned in internal/policy)",
	// handleLaunchAdmin: GET /api/launch/sessions lists the live terminal
	// sessions and DELETE /api/launch/<ref> closes one. It starts nothing;
	// the launch routes are /api/terminal/launch and /api/tools/launch,
	// which R-168 asks about.
	"/api/launch/ | launch": "lists live terminal sessions and closes one; it launches nothing",
	// The security assessments module's routes (read only to this lane).
	// The box verb's --yes is the copy consent with no disclosure, which no
	// route has: /api/security/assessments, /plan and /report are GETs, and
	// /launch is R-168 asked by the guard and held for the person's
	// confirm (launch_hold.go agentLaunchRoutes) like every launch route.
	// Raising the launch route to deny for a box body is an operator option
	// (report, V1492-GUARD round 3).
	"/api/security/assessments | security assess box":        "GET only: the assessments list",
	"/api/security/assessments/plan | security assess box":   "GET only: the assessment plan",
	"/api/security/assessments/report | security assess box": "GET only: a run's report",
	"/api/security/assessments/launch | security assess box": "R-168 asks the route and the dashboard holds it for the person's confirm; the box disclosure the CLI's --yes skips has no route form",
	// `security scan` is denied only with --reach or --allow-unisolated (the
	// Go source check; the probe's unknown --yes reads deny-biased). Scan now
	// runs the actionlint, dependency, Opengrep and IaC steps
	// (scanNowSteps) and has no Go source check step.
	"/api/security/scan | security scan": "Scan now has no Go source check step, the only scan the verb row denies",
	// The parity table pairs the setup wizard's telemetry step with usage
	// telemetry's consent; the route points an AI tool's OpenTelemetry
	// exporter at this machine's own receiver (clientwire.WireTelemetry).
	// The consent's route, POST /api/telemetry/consent, is R-165's
	// (TestPersonOnlyRoutesAreGuarded).
	"/api/setup/telemetry | telemetry consent": "wires an AI tool's OTel exporter to this machine's receiver; it is not the usage telemetry consent",
	// orgShellHeldVerbHandler answers hold, discard and fetch, and 404 to
	// any other verb: a held box is resumed through a launch, which R-168
	// asks about.
	"POST /api/terminal/sandbox/orgshell/held/{run}/{verb} | sandbox org-shell resume": "the route's verbs are hold, discard and fetch; it has no resume",
}

// guardTwinRequests are the concrete requests a pair is checked with where
// the served pattern is a prefix whose subroute no twin table names.
var guardTwinRequests = map[string]string{
	"/api/terminal/pending/ | terminals confirm": "POST /api/terminal/pending/{id}/confirm",
}

// TestEveryGuardedVerbsWebTwinIsAsGuarded pins review M2 (v1.49.2 lane GUARD
// round 3): a dashboard route that does what a guarded CLI verb does is
// guarded at least as strictly as the verb, so an agent cannot take the web
// door. TestEveryDashVerbIsAsGuardedAsItsRoute checks only the other
// direction, and only for dashVerbs (CLI verbs that call their route):
// `observer enroll` and `observer connect` talk to the org server
// themselves, so `/api/enrolment/enrol` and the IdP routes, their web twins,
// were in neither check and stayed unguarded. The routes are read from the
// real mux registration (webDashboardRoutes), and each is paired with every
// verb either twin table names for it (dashboardWebParity's verbs,
// cliWebTwins' local-dashboard rows): a route added later is checked with no
// row here. The verb is read at its strictest (bare, with an argument, with
// --yes; on a managed node, guardVerdict), and the route as a POST with no
// body and with a body the guard cannot read (deny-biased: the most a route
// row can read it as).
func TestEveryGuardedVerbsWebTwinIsAsGuarded(t *testing.T) {
	served := webDashboardRoutes(t)
	mux := http.NewServeMux()
	for _, pattern := range served {
		func() {
			defer func() { _ = recover() }() // a pattern two route sets share
			mux.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
		}()
	}
	// resolve is the served pattern that answers method path: the real
	// mux's own matching, so a prefix pattern or a {wildcard} resolves the
	// way the dashboard resolves it.
	resolve := func(method, path string) string {
		_, pattern := mux.Handler(httptest.NewRequest(method, path, nil))
		return pattern
	}
	type twin struct{ method, path string }
	// twins: served pattern -> verb -> the concrete request the pair is
	// checked with (a twin table's own route when it names one).
	twins := map[string]map[string]twin{}
	add := func(pattern, verb string, tw twin) {
		if twins[pattern] == nil {
			twins[pattern] = map[string]twin{}
		}
		twins[pattern][verb] = tw // a later, more concrete source wins
	}
	for _, pattern := range served {
		p, ok := dashboardWebParity[pattern]
		if !ok {
			continue
		}
		method, path, hasMethod := strings.Cut(pattern, " ")
		if !hasMethod {
			method, path = http.MethodPost, pattern
		}
		path = routePlaceholder.ReplaceAllString(path, "x")
		for _, v := range p.names() {
			add(pattern, v, twin{method, path})
		}
	}
	for verb, tw := range cliWebTwins {
		if tw.App != "" || tw.Route == "" {
			continue
		}
		method, path, hasMethod := strings.Cut(tw.Route, " ")
		if !hasMethod {
			method, path = http.MethodPost, tw.Route
		}
		path = routePlaceholder.ReplaceAllString(path, "x")
		pattern := resolve(method, path)
		if pattern == "" {
			t.Errorf("cliWebTwins[%q] names %q, which the dashboard does not serve", verb, tw.Route)
			continue
		}
		add(pattern, verb, twin{method, path})
	}
	// The dashVerbs name their route concretely (a prefix pattern such as
	// /api/session/ serves many verbs), so they come last and their request
	// is the one a pair is checked with.
	for _, dv := range dashVerbs {
		method, path := dv.routePath()
		if method == "" {
			method = http.MethodPost
		}
		path = routePlaceholder.ReplaceAllString(path, "x")
		pattern := resolve(method, path)
		if pattern == "" {
			t.Errorf("dashVerbs %q names %s %s, which the dashboard does not serve", dv.Path, method, dv.Route)
			continue
		}
		add(pattern, dv.Path, twin{method, path})
	}
	patterns := make([]string, 0, len(twins))
	for r := range twins {
		patterns = append(patterns, r)
	}
	sort.Strings(patterns)
	guardedPairs := 0
	usedExempt, usedRequest := map[string]bool{}, map[string]bool{}
	for _, pattern := range patterns {
		verbs := make([]string, 0, len(twins[pattern]))
		for v := range twins[pattern] {
			verbs = append(verbs, v)
		}
		sort.Strings(verbs)
		for _, verb := range verbs {
			tw := twins[pattern][verb]
			key := pattern + " | " + verb
			if req, ok := guardTwinRequests[key]; ok {
				usedRequest[key] = true
				method, path, _ := strings.Cut(req, " ")
				if resolve(method, path) != pattern {
					t.Errorf("guardTwinRequests[%q] = %q, which the dashboard does not serve under %s", key, req, pattern)
				}
				tw = twin{method, routePlaceholder.ReplaceAllString(path, "x")}
			}
			if tw.method == http.MethodGet || tw.method == http.MethodHead {
				continue
			}
			verbRank, verbRule, verbLine := guardStrictest(t,
				"observer "+verb,
				"observer "+verb+" x",
				"observer "+verb+" --yes",
				"observer "+verb+" x --yes",
			)
			if verbRank == 0 {
				continue
			}
			guardedPairs++
			url := "http://127.0.0.1:8821" + tw.path
			routeRank, routeRule, _ := guardStrictest(t,
				"curl -X "+tw.method+" "+url,
				"curl -X "+tw.method+" -d @body.json "+url,
			)
			if routeRank >= verbRank {
				continue
			}
			if why := guardTwinRouteExempt[key]; why != "" {
				usedExempt[key] = true
				continue
			}
			t.Errorf("%s %s (%s, the web twin of `observer %s`): the guard gives the route %q rank %d, but `%s` gets %s rank %d; add a guardGrantRoutes or consentAskRoutes row in internal/policy/rules_selfapproval.go, or a reasoned guardTwinRouteExempt entry %q", tw.method, tw.path, pattern, verb, routeRule, routeRank, verbLine, verbRule, verbRank, key)
		}
	}
	if guardedPairs < 20 {
		t.Fatalf("only %d guarded verbs have a web twin route; the pin would be vacuous", guardedPairs)
	}
	// An entry for a route this build does not serve (an edition compiles
	// its module out: the minimal edition has no org sandbox) has nothing to
	// name here; the full build still requires every entry to be used.
	isServed := map[string]bool{}
	for _, pattern := range served {
		isServed[pattern] = true
	}
	inBuild := func(key string) bool {
		pattern, _, _ := strings.Cut(key, " | ")
		return isServed[pattern]
	}
	for key := range guardTwinRequests {
		if !usedRequest[key] && inBuild(key) {
			t.Errorf("guardTwinRequests[%q] names no pair", key)
		}
	}
	for key := range guardTwinRouteExempt {
		if !usedExempt[key] && inBuild(key) {
			t.Errorf("guardTwinRouteExempt[%q] exempts nothing: the pair is as guarded as its verb now, or no longer a pair; remove it", key)
		}
	}
}
