package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
)

// webDashboardRoutes is every route the dashboard serves to the web UI, read
// from the real registration: the dashboard's own reg() table plus the
// ExtraRoutes `observer start` mounts (start.go), built the same way.
func webDashboardRoutes(t *testing.T) []string {
	t.Helper()
	database, err := dbtemplate.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "observer.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	s, err := dashboard.New(dashboard.Options{DB: database})
	if err != nil {
		t.Fatal(err)
	}
	routes := s.RegisteredRoutes()
	routes = append(routes, obsRoutePatterns()...)
	for _, set := range [][]string{
		extraPatterns(hostedDashboardRoutes("", nil)),
		extraPatterns(gatesSandboxDashboardRoutes("")),
		extraPatterns(sandholdDashboardRoutes("", nil)),
		extraPatterns(sdkSandboxRoutes(context.Background(), "", nil)),
		extraPatterns(telemetryDashboardRoutes(nil)),
		extraPatterns(cliTwinDashboardRoutes(cliTwinEnv{})),
	} {
		routes = append(routes, set...)
	}
	sort.Strings(routes)
	return routes
}

// findVerb resolves a verb path ("guard mcp list") in the real command tree
// and reports whether it names exactly that command.
func findVerb(root *cobra.Command, verb string) bool {
	c := root
	for _, part := range strings.Fields(verb) {
		next := dashChild(c, part)
		if next == nil {
			return false
		}
		c = next
	}
	return c != root
}

// TestDashboardWebCLIParity: every dashboard route the web UI uses has a CLI
// verb, a reasoned exemption, or a TODO row (reachable via `observer api`),
// and the TODO list never grows.
func TestDashboardWebCLIParity(t *testing.T) {
	routes := webDashboardRoutes(t)
	if len(routes) < 400 {
		t.Fatalf("only %d routes found; the walk would be vacuous", len(routes))
	}
	root := newRootCmd()
	seen := map[string]bool{}
	todo := 0
	for _, r := range routes {
		seen[r] = true
		p, ok := dashboardWebParity[r]
		if !ok {
			t.Errorf("dashboard route %q has no CLI verb: add a verb (dashverbs.go is one row) and a row in webparity.go, or a reasoned exemption", r)
			continue
		}
		set := 0
		for _, v := range []string{p.Verb, p.Exempt, p.TODO} {
			if strings.TrimSpace(v) != "" {
				set++
			}
		}
		if set != 1 {
			t.Errorf("row %q must set exactly one of Verb, Exempt, TODO", r)
		}
		if p.Verb == "" && len(p.Also) > 0 {
			t.Errorf("row %q sets Also without Verb", r)
		}
		for _, v := range p.names() {
			// A verb of a component this build compiled out is only its
			// stand-in, with no subcommands (D-535).
			if !findVerb(root, v) && !verbCompiledOut(v) {
				t.Errorf("row %q names `observer %s`, which is not in the command tree", r, v)
			}
		}
		if p.TODO != "" {
			todo++
		}
	}
	for r := range dashboardWebParity {
		// A route of a component this build compiled out (the obs routes
		// without obs) is not registered by design.
		if !seen[r] && !routeCompiledOut(r) {
			t.Errorf("row %q names a route the dashboard does not register (stale row)", r)
		}
	}
	for prefix, id := range taggedRouteOwners {
		if compiledOut(id) {
			continue
		}
		covers := false
		for r := range seen {
			if routeUnder(r, prefix) {
				covers = true
				break
			}
		}
		if !covers {
			t.Errorf("taggedRouteOwners[%q]: no registered route lies under it (stale row)", prefix)
		}
	}
	if todo > webParityTODOMax {
		t.Errorf("%d TODO rows, more than webParityTODOMax %d: a new route needs a verb, not a TODO", todo, webParityTODOMax)
	}
	if todo < webParityTODOMax {
		t.Errorf("%d TODO rows, fewer than webParityTODOMax %d: lower the ratchet", todo, webParityTODOMax)
	}
}

// TestDashVerbsCallTheirRoute: every named dashboard verb calls a route the
// dashboard registers (so it reads the page's own data source), and its row
// in the parity table points back at it.
func TestDashVerbsCallTheirRoute(t *testing.T) {
	routes := map[string]bool{}
	for _, r := range webDashboardRoutes(t) {
		routes[r] = true
	}
	for _, v := range dashVerbs {
		method, path := v.routePath()
		var pattern string
		switch {
		case routes[method+" "+path]:
			pattern = method + " " + path
		case routes[path]:
			pattern = path
		default:
			// A bare subtree registration ("/api/action/") serves "/api/action/{id}".
			if i := strings.Index(path, "{"); i > 0 && routes[path[:i]] {
				pattern = path[:i]
			}
		}
		if pattern == "" {
			if routeCompiledOut(path) {
				continue // a route of a component this build compiled out (D-535)
			}
			t.Errorf("verb %q calls %s %s, which the dashboard does not register", v.Path, method, path)
			continue
		}
		if row := dashboardWebParity[pattern]; !row.has(v.Path) {
			t.Errorf("verb %q calls %q but that route's parity row names %q", v.Path, pattern, row.names())
		}
	}
}

// extraPatterns lists the patterns of a set of ExtraRoutes.
func extraPatterns(rs []dashapi.ExtraRoute) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Pattern)
	}
	return out
}

// TestDashVerbExitCodesAndRequests pins what a named verb sends and how the
// daemon's answer maps onto the exit code (dashExitCodesHelp: 0 ok, 1 error,
// 2 usage, 3 not found, 4 refused, 5 upstream).
func TestDashVerbExitCodesAndRequests(t *testing.T) {
	type call struct{ method, path, body string }
	var got []call
	status := 200
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, call{method, path, string(body)})
		return dashResponse{Status: status, Body: []byte(`{"ok":true}`)}, nil
	}
	run := func(args ...string) error {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		return root.Execute()
	}
	exitOf := func(err error) int {
		if err == nil {
			return 0
		}
		var ec exitErr
		if errors.As(err, &ec) {
			return int(ec)
		}
		return -1
	}
	cases := []struct {
		args   []string
		status int
		exit   int
		want   *call
	}{
		{args: []string{"remote", "sessions", "revoke", "fp1"}, exit: 2},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 200, exit: 0, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 403, exit: 4, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 401, exit: 4, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 409, exit: 4, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 404, exit: 3, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 400, exit: 1, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"remote", "sessions", "revoke", "fp1", "--yes"}, status: 503, exit: 5, want: &call{"DELETE", "/api/remote/sessions/fp1", `{}`}},
		{args: []string{"notifications", "set", "a", "b", "--action", "read"}, status: 200, exit: 0, want: &call{"POST", "/api/notifications/state", `{"action":"read","ids":["a","b"]}`}},
		{args: []string{"notifications", "set"}, exit: 2},
		{args: []string{"actions", "show", "x/y"}, status: 200, exit: 0, want: &call{"GET", "/api/action/x%2Fy", ""}},
		{args: []string{"analysis", "headline", "--days", "7"}, status: 200, exit: 0, want: &call{"GET", "/api/analysis/headline?days=7", ""}},
		{args: []string{"api", "get", "/api/status"}, status: 200, exit: 0, want: &call{"GET", "/api/status", ""}},
		{args: []string{"api", "get", "status"}, exit: 2},
		{args: []string{"api", "delete", "/api/sdk/apps/x"}, exit: 2},
		{args: []string{"api", "post", "/api/config/reload"}, status: 500, exit: 5, want: &call{"POST", "/api/config/reload", `{}`}},
		{args: []string{"api", "get", "/api/nope"}, status: 404, exit: 3, want: &call{"GET", "/api/nope", ""}},
		{args: []string{"api", "put", "/api/guard/policy"}, status: 403, exit: 4, want: &call{"PUT", "/api/guard/policy", `{}`}},
	}
	for _, tc := range cases {
		got = nil
		status = tc.status
		args, omitted := editionVerbArgs(t, tc.args)
		e := exitOf(run(args...))
		if omitted {
			checkOmittedVerb(t, tc.args, e, len(got))
			continue
		}
		if e != tc.exit {
			t.Errorf("%v: exit %d, want %d", tc.args, e, tc.exit)
		}
		switch {
		case tc.want == nil && len(got) != 0:
			t.Errorf("%v: sent %v, want nothing sent", tc.args, got)
		case tc.want != nil && (len(got) != 1 || got[0] != *tc.want):
			t.Errorf("%v: sent %v, want %v", tc.args, got, *tc.want)
		}
	}
}

// TestEveryDashVerbSendsItsRoute runs EVERY named dashboard verb once (T10b)
// with placeholder arguments against a stubbed daemon and checks it sends its
// route's method to its route's path (arguments filled in, path-escaped); a
// destructive verb without --yes and a body-replacing save without a body
// both exit 2 and send nothing.
func TestEveryDashVerbSendsItsRoute(t *testing.T) {
	type call struct{ method, path string }
	var got []call
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	hostedActiveForTest(t, true) // the hosted group's own gate, not the route's
	dashCall = func(_ context.Context, _ string, method, path string, _ []byte) (dashResponse, error) {
		got = append(got, call{method, path})
		return dashResponse{Status: 200, Body: []byte(`{}`)}, nil
	}
	run := func(args ...string) error {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		return root.Execute()
	}
	for _, v := range dashVerbs {
		method, route := v.routePath()
		args, omitted := editionVerbArgs(t, strings.Fields(v.Path))
		if omitted {
			got = nil
			checkOmittedVerb(t, args, verbExitCode(run(args...)), len(got))
			continue
		}
		want := route
		for i, a := range v.Args {
			name := strings.TrimSuffix(a, "...")
			val := fmt.Sprintf("a%d", i)
			args = append(args, val)
			want = strings.ReplaceAll(want, "{"+name+"}", val)
		}
		if method != http.MethodGet {
			if v.NeedsBody {
				got = nil
				if err := run(append(append([]string(nil), args...), "--yes")...); err == nil || len(got) != 0 {
					t.Errorf("%s: a body-replacing save without a body must exit 2 and send nothing (err %v, sent %v)", v.Path, err, got)
				}
			}
			args = append(args, "--data", `{"t10b":1}`)
		}
		if v.Destructive {
			got = nil
			if err := run(args...); err == nil || len(got) != 0 {
				t.Errorf("%s: without --yes must exit 2 and send nothing (err %v, sent %v)", v.Path, err, got)
			}
			args = append(args, "--yes")
		}
		got = nil
		if err := run(args...); err != nil {
			t.Errorf("%s %v: %v", v.Path, args, err)
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s: sent %d requests, want 1", v.Path, len(got))
			continue
		}
		p, _, _ := strings.Cut(got[0].path, "?")
		if got[0].method != method || p != want {
			t.Errorf("%s: sent %s %s, want %s %s", v.Path, got[0].method, p, method, want)
		}
	}
}

// TestDashExitCodeMapping pins the shared exit-code scheme (dashExitCodesHelp):
// every HTTP status class and every no-answer failure maps to the code shctl
// uses, and a held launch keeps 6.
func TestDashExitCodeMapping(t *testing.T) {
	for status, want := range map[int]int{
		200: 0, 204: 0, 400: 1, 422: 1, 413: 1, 404: 3, 410: 3,
		401: 4, 403: 4, 409: 4, 423: 4, 429: 4, 500: 5, 502: 5, 503: 5, 504: 5,
	} {
		if got := dashExitForStatus(status); got != want {
			t.Errorf("HTTP %d: exit %d, want %d", status, got, want)
		}
	}
	refused := &url.Error{Op: "Post", URL: "http://127.0.0.1:1/api/x", Err: syscall.ECONNREFUSED}
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"connection refused":      {refused, 5},
		"timeout":                 {context.DeadlineExceeded, 5},
		"no daemon":               {&dashCallError{dashExitUpstream, errors.New("no running Observer daemon")}, 5},
		"another database":        {&dashCallError{dashExitRefused, errors.New("another database")}, 4},
		"wrapped no daemon":       {fmt.Errorf("x: %w", &dashCallError{dashExitUpstream, errors.New("y")}), 5},
		"a local failure":         {errors.New("bad config"), 1},
		"wrapped refused connect": {fmt.Errorf("the org server did not answer: %w", refused), 5},
	} {
		if got := dashErrExit(tc.err); got != tc.want {
			t.Errorf("%s: exit %d, want %d", name, got, tc.want)
		}
	}
	if dashExitHeld != 6 {
		t.Errorf("dashExitHeld = %d, want 6 (observer launch's held code)", dashExitHeld)
	}
}
