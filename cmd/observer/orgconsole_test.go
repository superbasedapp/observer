package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	orgMountedLiteralRE = regexp.MustCompile(`"(GET|POST|PUT|PATCH|DELETE) (/[^"\s]*)"`)
	orgMountedGenRE     = regexp.MustCompile(`http\.Method(Get|Post|Put|Patch|Delete)\+" "\+options\.BaseURL\+"(/[^"]*)"`)
)

// orgServerMountedRoutes scans internal/orgserver's non-test sources for every
// mounted "METHOD /path" route, the same scan as the org server's own
// router-to-OpenAPI gate (internal/orgserver/openapi_parity_test.go).
func orgServerMountedRoutes(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	root := filepath.Join("..", "..", "internal", "orgserver")
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, rerr := os.ReadFile(path) //nolint:gosec // G122: test reads its own repo tree
		if rerr != nil {
			return rerr
		}
		if filepath.Base(path) == "server.gen.go" {
			for _, m := range orgMountedGenRE.FindAllStringSubmatch(string(raw), -1) {
				out[strings.ToUpper(m[1])+" "+m[2]] = true
			}
			return nil
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, ix := range orgMountedLiteralRE.FindAllStringSubmatchIndex(line, -1) {
				if end := ix[1]; end < len(line) && line[end] == '+' {
					continue
				}
				out[line[ix[2]:ix[3]]+" "+line[ix[4]:ix[5]]] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan org server routes: %v", err)
	}
	if len(out) < 800 {
		t.Fatalf("found only %d org server routes; the scan is broken", len(out))
	}
	return out
}

// orgNonConsoleRoutes classifies every mounted org server route that is not
// a web console page or action, by path prefix, with why it has no
// `org-console` verb.
var orgNonConsoleRoutes = []struct{ prefix, reason string }{
	{"/api/agent/", "the node agent's rail (the observer daemon calls it with its machine credential; `observer org ...` verbs drive it)"},
	{"/api/v1/policy-bundle", "the node agent's signed policy bundle pull"},
	{"/api/collector/", "the stateless collector's heartbeat"},
	{"/api/ci/", "the CI rail (a pipeline's CI token; `observer security ci`)"},
	{"/scim/v2/", "SCIM provisioning protocol the identity provider calls"},
	{"/ingest/", "telemetry ingest (OTLP, vendor exports, cloud sessions)"},
	{"/v1/opamp", "OpAMP protocol for collectors"},
	{"/auth/", "browser sign-in redirects and pages; the CLI signs in with `org-console login`"},
	{"/saml/", "SAML browser protocol endpoints"},
	{"/enrol/idp", "server-rendered IdP enrolment pages for a machine's browser"},
	{"/sandbox/openshell/approve", "server-rendered OpenShell device approval page"},
	{"/api/org/me/cli-session", "the pasted-cookie exchange `org-console login --cookie` makes (v1.49.2 review R2-S3); it is part of login, not a verb of its own"},
	{"/api/org/me/device/approve", "approving a CLI sign-in is done on the console's page in a browser (the server refuses a request without the browser's Sec-Fetch-Site: same-origin, v1.49.2 ORG-S4), so it is not a CLI verb"},
	{"/healthz", "liveness probe"},
	{"/readyz", "readiness probe"},
	{"/metrics", "Prometheus exposition"},
}

// TestOrgConsoleWebCLIParity: every org server route is a console verb or a
// classified non-console route; every table row is still mounted; every
// verb has a unique name and installs into the command tree.
func TestOrgConsoleWebCLIParity(t *testing.T) {
	mounted := orgServerMountedRoutes(t)
	inTable := map[string]bool{}
	for _, r := range orgConsoleRoutes {
		if inTable[r] {
			t.Errorf("route %q is listed twice", r)
		}
		inTable[r] = true
		if !mounted[r] {
			t.Errorf("row %q names a route the org server no longer mounts (stale row)", r)
		}
	}
	var missing []string
	for r := range mounted {
		if inTable[r] {
			continue
		}
		_, p, _ := strings.Cut(r, " ")
		classified := false
		for _, c := range orgNonConsoleRoutes {
			if strings.HasPrefix(p, c.prefix) {
				classified = true
				break
			}
		}
		if !classified {
			missing = append(missing, r)
		}
	}
	sort.Strings(missing)
	for _, r := range missing {
		t.Errorf("org server route %s has no `observer org-console` verb: add it to orgconsole_routes.go (or classify the prefix in orgNonConsoleRoutes with a reason)", r)
	}
	seen := map[string]string{}
	for _, v := range orgConsoleVerbs() {
		name := strings.Join(v.Words, " ")
		if prev, dup := seen[name]; dup {
			t.Errorf("verb %q names both %s and %s %s", name, prev, v.Method, v.Route)
		}
		seen[name] = v.Method + " " + v.Route
	}
	root := newRootCmd() // panics on a duplicate or a leaf that is also a group
	oc := dashChild(root, "org-console")
	if oc == nil {
		t.Fatal("observer org-console is not in the command tree")
	}
	for _, v := range orgConsoleVerbs() {
		if !findVerb(oc, strings.Join(v.Words, " ")) {
			t.Errorf("verb %v is not in the tree", v.Words)
		}
	}
	if len(orgConsoleVerbs()) != len(orgConsoleRoutes) {
		t.Errorf("%d verbs for %d routes", len(orgConsoleVerbs()), len(orgConsoleRoutes))
	}
}

// TestOrgConsoleVerbNames pins the naming rule on representative routes.
func TestOrgConsoleVerbNames(t *testing.T) {
	vs := nameOrgConsoleVerbs([]string{
		"GET /api/org/members",
		"POST /api/org/members/invite",
		"POST /api/org/members/{id}/deactivate",
		"GET /api/org/teams",
		"POST /api/org/teams",
		"GET /api/org/teams/{id}",
		"PUT /api/org/teams/{id}",
		"PATCH /api/org/teams/{id}",
		"DELETE /api/org/teams/{id}",
		"POST /api/org/messages",
		"POST /api/org/messages/threads/{id}/close",
		"POST /api/org/updates/rollouts/{id}/{verb}",
		"GET /api/setup/status",
	})
	want := []string{
		"members get",
		"members invite",
		"members deactivate",
		"teams get",
		"teams create",
		"teams show",
		"teams set",
		"teams update",
		"teams delete",
		"messages create",
		"messages threads close",
		"updates rollouts run",
		"setup status get",
	}
	for i, v := range vs {
		if got := strings.Join(v.Words, " "); got != want[i] {
			t.Errorf("%s %s: verb %q, want %q", v.Method, v.Route, got, want[i])
		}
	}
	if !vs[2].Destructive() || vs[0].Destructive() || !vs[8].Destructive() {
		t.Error("destructive marking: deactivate and DELETE need --yes, a read does not")
	}
}

// TestOrgConsoleRequestsAndExitCodes pins what a verb sends, which
// credential it carries and the exit codes.
func TestOrgConsoleRequestsAndExitCodes(t *testing.T) {
	type call struct{ method, path, body, auth, cookie string }
	var got []call
	status := 200
	orig, origEnrolled := orgConsoleCall, orgConsoleEnrolledURL
	t.Cleanup(func() { orgConsoleCall, orgConsoleEnrolledURL = orig, origEnrolled })
	// The token and the older session file record no origin: they go to
	// the enrolled org server only (ORG-5), here org.example.
	orgConsoleEnrolledURL = func() string { return "https://org.example" }
	orgConsoleCall = func(_ context.Context, c orgConsoleConn, method, path string, body []byte) (dashResponse, http.Header, error) {
		ck := ""
		if c.cookie != nil {
			ck = c.cookie.Name + "=" + c.cookie.Value
		}
		got = append(got, call{method, path, string(body), c.token, ck})
		return dashResponse{Status: status, Body: []byte(`{"ok":true}`)}, http.Header{}, nil
	}
	dir := t.TempDir()
	tok := filepath.Join(dir, "tok")
	if err := os.WriteFile(tok, []byte("sbo-at-x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sess := filepath.Join(dir, "sess")
	if err := os.WriteFile(sess, []byte("sbo_org_session=abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSERVER_ORG_TOKEN", "")
	t.Setenv("OBSERVER_ORG_URL", "")
	t.Setenv("OBSERVER_ORG_SESSION_FILE", filepath.Join(dir, "none"))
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
	srv := "--server=https://org.example"
	cases := []struct {
		args   []string
		status int
		exit   int
		want   *call
	}{
		{args: []string{"org-console", "members", "get", srv, "--token-file", tok, "-f", "status=active"}, status: 200, exit: 0, want: &call{"GET", "/api/org/members?status=active", "", "sbo-at-x", ""}},
		{args: []string{"org-console", "members", "deactivate", "u/1", srv, "--session-file", sess}, exit: 2},
		{args: []string{"org-console", "members", "deactivate", "u/1", srv, "--session-file", sess, "--yes"}, status: 200, exit: 0, want: &call{"POST", "/api/org/members/u%2F1/deactivate", "", "", "sbo_org_session=abc"}},
		{args: []string{"org-console", "members", "invite", srv, "--session-file", sess, "-f", "email=a@b.c", "-F", "admin=true"}, status: 403, exit: 4, want: &call{"POST", "/api/org/members/invite", `{"admin":true,"email":"a@b.c"}`, "", "sbo_org_session=abc"}},
		{args: []string{"org-console", "members", "deactivate", srv, "--yes"}, exit: 2},
		{args: []string{"org-console", "members", "get", "--server=http://org.example"}, exit: 2},
		{args: []string{"org-console", "members", "get", "--server=http://127.0.0.1:8443"}, status: 200, exit: 0, want: &call{"GET", "/api/org/members", "", "", ""}},
		{args: []string{"org-console", "call", "POST", "/api/org/x", srv}, exit: 2},
		{args: []string{"org-console", "call", "get", "/api/org/me", srv, "--token-file", tok}, status: 200, exit: 0, want: &call{"GET", "/api/org/me", "", "sbo-at-x", ""}},
	}
	for _, tc := range cases {
		got = nil
		status = tc.status
		if e := exitOf(run(tc.args...)); e != tc.exit {
			t.Errorf("%v: exit %d, want %d", tc.args, e, tc.exit)
		}
		switch {
		case tc.want == nil && len(got) != 0:
			t.Errorf("%v: sent %v, want nothing", tc.args, got)
		case tc.want != nil && (len(got) != 1 || got[0] != *tc.want):
			t.Errorf("%v: sent %v, want %v", tc.args, got, *tc.want)
		}
	}
}
