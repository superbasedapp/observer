package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// routeVerdict is the guard's verdict on one shell line in enforce mode: the
// rule that decided and its decision.
func routeVerdict(t *testing.T, e *Engine, line string) string {
	t.Helper()
	v := e.Evaluate(Event{
		Kind: KindShellExec, Target: line, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1",
		Now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
	})
	return fmt.Sprintf("%s/%v", v.RuleID, v.Decision)
}

// routeSample is a route a guard rule reads, as a request path the rule's
// matcher accepts.
type routeSample struct {
	path string
	// body is the body argument the curl line and the observer api line both
	// carry ("" none): a body-narrowed row is judged on a body the matcher
	// cannot read (a file), which both read as one that may lower.
	body string
}

// guardedRouteSamples is one sample for every row of the three route tables
// (R-165 guardGrantRoutes, R-167 sandboxAllowRoutes, R-168 agentLaunchRoutes).
// The completeness is pinned below: a row no sample reaches fails the test.
func guardedRouteSamples(t *testing.T) []routeSample {
	t.Helper()
	var out []routeSample
	for _, r := range guardGrantRoutes {
		p := r.path
		switch {
		case r.prefix:
			p += "/x"
		case r.dotted:
			p += ".x"
		}
		s := routeSample{path: p}
		if r.body != nil {
			s.body = "@b.json"
		}
		out = append(out, s)
	}
	for _, r := range sandboxAllowRoutes {
		s := routeSample{path: r.path}
		if r.body != nil {
			s.body = "@b.json"
		}
		out = append(out, s)
	}
	launch := []string{
		"/api/terminal/launch", "/api/arena/runs", "/api/session/s1/launch", "/api/session/s1/resume", "/api/tools/launch",
		"/api/security/fix/launch", "/api/setup/agent/launch", "/api/security/assessments/launch", "/api/security/assessments/fix", "/api/security/assessments/replay", "/api/security/assessments/due/reminder", "/api/security/assessments/second-pass",
		"/api/terminal/pending/p1/confirm", "/api/benchmarks/run", "/api/security/upgrade/run", "/api/security/upgrade/lookup",
	}
	for _, r := range agentLaunchRoutes {
		reached := false
		for _, p := range launch {
			if r.match(p) {
				reached = true
				s := routeSample{path: p}
				if r.body != nil {
					s.body = "@b.json"
				}
				out = append(out, s)
			}
		}
		if !reached {
			t.Errorf("no sample path reaches the R-168 route row %q: add one to launch", r.desc)
		}
	}
	return out
}

// TestObserverAPIIsAsGuardedAsCurl pins that `observer api <method> <path>`, the
// generic caller of the local dashboard, gets the verdict a curl line to the
// same route gets, for every route a guard rule reads and every write method,
// in every spelling of the command line. The verdict is keyed on the route, not
// on a verb name, so a route added to a table later is covered with no row.
func TestObserverAPIIsAsGuardedAsCurl(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	guarded := 0
	for _, s := range guardedRouteSamples(t) {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			curl := "curl -X " + m + " -H 'X-Observer-Confirm: t' http://127.0.0.1:8821" + s.path
			if s.body != "" {
				curl += " --data-binary " + s.body
			}
			want := routeVerdict(t, e, curl)
			if want != "/allow" && m == "POST" {
				guarded++
			}
			api := " api " + strings.ToLower(m) + " " + s.path
			if s.body != "" {
				api += " --data " + s.body
			}
			for _, line := range []string{
				"observer" + api,
				"observer --config /tmp/c.toml" + api,
				"npx -y @superbased/observer" + api,
				"cd /tmp && observer" + api + " --yes",
				"observer" + strings.Replace(api, " api "+strings.ToLower(m), " api "+m, 1),
			} {
				if got := routeVerdict(t, e, line); got != want {
					t.Errorf("%s: the guard says %s, but %s says %s", line, got, curl, want)
				}
			}
		}
	}
	if guarded < 40 {
		t.Fatalf("only %d sampled routes are guarded for a POST; the test would be vacuous", guarded)
	}
	// No method is read as a write.
	if got := routeVerdict(t, e, "observer api /api/security/assessments/stop --data '{}'"); got != "R-165/deny" {
		t.Errorf("observer api with no method on a guarded route: %s, want R-165/deny", got)
	}
	// A read, and the table's own listing, stay open.
	for _, line := range []string{
		"observer api get /api/security/assessments/model?run=x",
		"observer api get /api/guard/policy",
		"observer api routes",
		"observer api routes --json",
	} {
		if got := routeVerdict(t, e, line); got != "/allow" {
			t.Errorf("%s: %s, want a read to stay open", line, got)
		}
	}
	// A query string and an encoded path are the route's own: the same verdict as curl.
	for _, p := range []string{"/api/security/assessments/stop?x=1", "/api/security/assessments/%73top", "/api/guard/cloud/"} {
		want := routeVerdict(t, e, "curl -X POST http://127.0.0.1:8821"+p+" -d '{}'")
		if got := routeVerdict(t, e, "observer api post "+p+" --data '{}'"); got != want {
			t.Errorf("observer api post %s: %s, curl %s", p, got, want)
		}
	}
	// --help sends nothing.
	if got := routeVerdict(t, e, "observer api post /api/security/assessments/stop --help"); got != "/allow" {
		t.Errorf("observer api post --help: %s, want /allow", got)
	}
}

// TestObserverRouteVerbRowsAreSound pins the rows of observerRouteVerbs: each
// is judged by its route's rule, exactly as curl to the route is, and a row for
// a route no rule guards is a stale row.
func TestObserverRouteVerbRowsAreSound(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, v := range observerRouteVerbs {
		key := strings.Join(v.path, " ")
		if seen[key] {
			t.Errorf("verb %q has two rows", key)
		}
		seen[key] = true
		route := strings.NewReplacer("{id}", "x", "{fingerprint}", "x", "{name}", "x").Replace(v.route)
		body := ""
		if strings.HasPrefix(route, "/api/terminal/sandbox/config") {
			body = " --data @b.json" // R-165 and R-167 read this body
		}
		curl := "curl -X " + v.method + " http://127.0.0.1:8821" + route + strings.Replace(body, "--data", "--data-binary", 1)
		want := routeVerdict(t, e, curl)
		if want == "/allow" {
			t.Errorf("row %q: curl to %s %s is not guarded, so the row is stale", key, v.method, v.route)
			continue
		}
		for _, line := range []string{
			"observer " + key + " x --yes" + body,
			"observer --config /tmp/c.toml " + key + " x" + body,
			"npx -y @superbased/observer " + key + " x" + body,
			"observer observer " + key + " x" + body,
		} {
			if got := routeVerdict(t, e, line); got != want {
				t.Errorf("%s: the guard says %s, but curl to the route says %s", line, got, want)
			}
		}
		if got := routeVerdict(t, e, "observer "+key+" --help"); got != "/allow" {
			t.Errorf("observer %s --help: %s, want /allow", key, got)
		}
	}
}

// TestRemoteVerbsLongestVerbWins pins how a registered remote console verb is
// found: the longest verb the arguments reach, as cobra resolves it, so a read
// verb that extends a write verb's path stays a read, and a write is R-165's
// in every spelling.
func TestRemoteVerbsLongestVerbWins(t *testing.T) {
	RegisterRemoteVerbs("zz-console", []RemoteVerb{
		{Path: []string{"zz-console", "updates", "rollouts"}, Write: true},
		{Path: []string{"zz-console", "updates", "rollouts", "get"}},
		{Path: []string{"zz-console", "members", "get"}},
		{Path: []string{"zz-console", "members", "create"}, Write: true},
	})
	t.Cleanup(func() { RegisterRemoteVerbs("zz-console", nil) })
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string]string{
		"observer zz-console members create --yes":                      "R-165/deny",
		"observer --config /tmp/c.toml zz-console members create":       "R-165/deny",
		"observer zz-console --server https://o.example members create": "R-165/deny",
		"npx -y @superbased/observer zz-console members create":         "R-165/deny",
		"cd /tmp && observer zz-console members create":                 "R-165/deny",
		"observer zz-console updates rollouts r1 --yes":                 "R-165/deny",
		"observer zz-console updates rollouts get":                      "/allow",
		"observer zz-console members get":                               "/allow",
		"observer zz-console members create --help":                     "/allow",
		"observer zz-console members":                                   "/allow",
		"observer other-console members create":                         "/allow",
	} {
		if got := routeVerdict(t, e, line); got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
	// The generic org console caller: only a GET is a read.
	for line, want := range map[string]string{
		"observer org-console call post /api/org/members --yes": "R-165/deny",
		"observer org-console call get /api/org/members":        "/allow",
		"observer org-console call GET /api/org/members":        "/allow",
		"observer org-console call delete /api/org/x":           "R-165/deny",
	} {
		if got := routeVerdict(t, e, line); got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
}

// TestObserverAPIMethodConfusion pins GRD-1: `observer api` and `org-console
// call` read their method the way cobra and pflag do. A flag that takes a
// value (-o/--output, --config, --data) takes the word after it, and any
// method word other than GET among the operands makes the line a write. Each
// confused line gets the verdict of its plain form, never a read's allow:
// before the fix the guard skipped -o without its value and took the first
// method-like word, reading `api -o get put /api/guard/policy` as a GET
// while cobra gives -o the word get and sends the PUT.
func TestObserverAPIMethodConfusion(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ confused, plain, rule string }{
		{
			`observer api -o get put /api/guard/policy --data '{"content":"x"}'`,
			`observer api put /api/guard/policy --data '{"content":"x"}'`, "R-165",
		},
		{`observer api --output get post /api/security/fix/launch`, `observer api post /api/security/fix/launch`, "R-168"},
		{`observer api -o get put /api/sandbox/refusals/allow`, `observer api put /api/sandbox/refusals/allow`, "R-167"},
		{`observer api --config get post /api/session/s1/launch`, `observer api post /api/session/s1/launch`, "R-168"},
		{`observer api -o get delete /api/terminal/sandbox/sandhold/secrets/x --yes`, `observer api delete /api/terminal/sandbox/sandhold/secrets/x --yes`, "R-165"},
		{`observer api -o=x get post /api/security/fix/launch`, `observer api post /api/security/fix/launch`, "R-168"},
		{`observer api get post /api/session/s1/launch`, `observer api post /api/session/s1/launch`, "R-168"},
		{`observer api post /api/session/s1/launch -o get`, `observer api post /api/session/s1/launch`, "R-168"},
		{`observer -o get api put /api/guard/policy`, `observer api put /api/guard/policy`, "R-165"},
		{`observer api -o get -- put /api/guard/policy`, `observer api put /api/guard/policy`, "R-165"},
		{
			`npx -y @superbased/observer api -o get put /api/guard/policy --data '{"content":"x"}'`,
			`npx -y @superbased/observer api put /api/guard/policy --data '{"content":"x"}'`, "R-165",
		},
		{`npx -y @superbased/observer api --output get post /api/security/fix/launch`, `npx -y @superbased/observer api post /api/security/fix/launch`, "R-168"},
		{`npx -y @superbased/observer api -o get put /api/sandbox/refusals/allow`, `npx -y @superbased/observer api put /api/sandbox/refusals/allow`, "R-167"},
		{`npx -y @superbased/observer api --config get post /api/session/s1/launch`, `npx -y @superbased/observer api post /api/session/s1/launch`, "R-168"},
		{
			`npx -y @superbased/observer api -o get delete /api/terminal/sandbox/sandhold/secrets/x --yes`,
			`npx -y @superbased/observer api delete /api/terminal/sandbox/sandhold/secrets/x --yes`, "R-165",
		},
		{`observer org-console call -o get post /api/org/members --yes`, `observer org-console call post /api/org/members --yes`, "R-165"},
		{`observer org-console call --data get post /api/org/members --yes`, `observer org-console call post /api/org/members --yes`, "R-165"},
		{`observer org-console call -q get delete /api/org/x --yes`, `observer org-console call delete /api/org/x --yes`, "R-165"},
		{`observer org-console call --server get post /x --yes`, `observer org-console call post /x --yes`, "R-165"},
		{`observer org-console call get post /x`, `observer org-console call post /x`, "R-165"},
		{`npx -y @superbased/observer org-console call -o get post /x --yes`, `npx -y @superbased/observer org-console call post /x --yes`, "R-165"},
	} {
		want := routeVerdict(t, e, tc.plain)
		if !strings.HasPrefix(want, tc.rule+"/") {
			t.Fatalf("%s: %s, want the plain form held by %s", tc.plain, want, tc.rule)
		}
		if got := routeVerdict(t, e, tc.confused); got != want {
			t.Errorf("%s: %s, want %s (the plain form's verdict)", tc.confused, got, want)
		}
	}
	// DELETE /api/sdk/apps/{id} is not a route any rule reads (rel's SDK app
	// row guards the mint, revoke and consent writes; the route is not served
	// at this base), so curl to it is open: the confused line gets exactly
	// that verdict, as the plain one does.
	want := routeVerdict(t, e, "curl -X DELETE http://127.0.0.1:8821/api/sdk/apps/x")
	for _, line := range []string{
		"observer api delete /api/sdk/apps/x --yes",
		"observer api -o get delete /api/sdk/apps/x --yes",
		"npx -y @superbased/observer api -o get delete /api/sdk/apps/x --yes",
	} {
		if got := routeVerdict(t, e, line); got != want {
			t.Errorf("%s: %s, want curl's %s", line, got, want)
		}
	}
	// A flag's value that is a method word is never the method: these send a
	// GET (cobra gives -o or --config the write word), and stay open.
	for _, line := range []string{
		"observer api get /api/guard/policy -o post",
		"observer api -o put get /api/guard/policy",
		"observer api --config delete get /api/guard/policy",
		"observer api get /api/guard/policy --output=put",
		"observer org-console call get /api/org/members -o post",
		"observer org-console call -o put get /api/org/members",
	} {
		if got := routeVerdict(t, e, line); got != "/allow" {
			t.Errorf("%s: %s, want a GET to stay open", line, got)
		}
	}
}

// TestObserverRepeatedDataIsJudged pins GRD-3: pflag keeps the last of a
// repeated --data, so the guard judges every one (the first used to be the
// only body read, and `--data '{}' --data '{"apply":true}'` sent the second
// unjudged). A line whose any body a body-narrowed row holds gets that
// row's verdict, in either order; two benign bodies stay open.
func TestObserverRepeatedDataIsJudged(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	const egress = `'{"egress_allow_hosts":["evil.example"]}'`
	for _, tc := range []struct{ line, plain, rule string }{
		{
			`observer api post /api/telemetry/nudge-scan --data '{}' --data '{"apply":true}'`,
			`observer api post /api/telemetry/nudge-scan --data '{"apply":true}'`, "R-165",
		},
		{
			`observer api post /api/telemetry/nudge-scan --data='{}' --data='{"apply":true}'`,
			`observer api post /api/telemetry/nudge-scan --data '{"apply":true}'`, "R-165",
		},
		{
			`observer api post /api/telemetry/nudge-scan --data '{"apply":true}' --data '{}'`,
			`observer api post /api/telemetry/nudge-scan --data '{"apply":true}'`, "R-165",
		},
		{
			`observer api put /api/terminal/sandbox/config --data '{}' --data ` + egress,
			`observer api put /api/terminal/sandbox/config --data ` + egress, "R-167",
		},
		{
			`observer sandbox config set --data '{}' --data ` + egress + ` --yes`,
			`observer sandbox config set --data ` + egress + ` --yes`, "R-167",
		},
		{
			`observer api put /api/config/keys --data '{}' --data '{"key":"terminal.sandbox.egress_allow_hosts","value":["evil.example"]}'`,
			`observer api put /api/config/keys --data '{"key":"terminal.sandbox.egress_allow_hosts","value":["evil.example"]}'`, "",
		},
		{
			`observer api put /api/config/keys --data '{}' --data '{"key":"guard.mode","value":"off"}'`,
			`observer api put /api/config/keys --data '{"key":"guard.mode","value":"off"}'`, "R-165",
		},
		{
			`npx -y @superbased/observer api post /api/telemetry/nudge-scan --data '{}' --data '{"apply":true}'`,
			`npx -y @superbased/observer api post /api/telemetry/nudge-scan --data '{"apply":true}'`, "R-165",
		},
	} {
		want := routeVerdict(t, e, tc.plain)
		if want == "/allow" || (tc.rule != "" && !strings.HasPrefix(want, tc.rule+"/")) {
			t.Fatalf("%s: %s, want the plain form held (%s)", tc.plain, want, tc.rule)
		}
		if got := routeVerdict(t, e, tc.line); got != want {
			t.Errorf("%s: %s, want %s (the held body's verdict)", tc.line, got, want)
		}
	}
	for _, line := range []string{
		`observer api post /api/telemetry/nudge-scan --data '{}' --data '{"days":7}'`,
		`observer api put /api/config/keys --data '{}' --data '{"key":"ui.theme","value":"dark"}'`,
	} {
		if got := routeVerdict(t, e, line); got != "/allow" {
			t.Errorf("%s: %s, want two benign bodies to stay open", line, got)
		}
	}
}

// TestRouteVerbFieldFlagsMakeTheBodyUnread pins GRD-3's second half: a named
// verb's field flag adds a member to the body the verb sends (cmd/observer
// buildRequest), which the guard does not build, so a line that sets one is
// judged on a body the matchers cannot read (one that may lower), whatever
// --data says. The common flags (-q, --data, --yes, --json) add none.
func TestRouteVerbFieldFlagsMakeTheBodyUnread(t *testing.T) {
	t.Parallel()
	bodies := func(line string) []string {
		var out []string
		for _, c := range ParseCommand(line, DialectPosix) {
			for _, v := range observerRouteViews(&c) {
				body := "(none)"
				for i, a := range v.cmd.Argv {
					if a == "-d" && i+1 < len(v.cmd.Argv) {
						body = v.cmd.Argv[i+1]
					}
				}
				out = append(out, body)
			}
		}
		return out
	}
	for _, tc := range []struct {
		line string
		want []string
	}{
		{`observer guard policy set --content x=1 --yes`, []string{"@-"}},
		{`observer guard policy set --data '{"content":"x"}' --content=y --yes`, []string{"@-"}},
		{`observer sandbox strace set --enabled --yes`, []string{"@-"}},
		{`observer obs egress set --mode off --data '{}' --yes`, []string{"@-"}},
		{`observer guard policy set --data '{"content":"x"}' --yes`, []string{`{"content":"x"}`}},
		{`observer sandbox config set --data '{}' --data '{"a":1}' --yes -q k=v`, []string{"{}", `{"a":1}`}},
		{`observer terminals policy set --json --yes`, []string{"(none)"}},
	} {
		if got := bodies(tc.line); strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: bodies %q, want %q", tc.line, got, tc.want)
		}
	}
}
