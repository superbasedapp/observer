package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// guardHelpTarget is one guarded verb whose help the guard reads through the
// verb's own flags (A5): path is the command under observer and need the
// arguments that make the plain line one the guard stops (its operands, and
// a flag such as nudge-scan's --apply that makes it a write).
type guardHelpTarget struct {
	path, need []string
}

// guardHelpTargets returns every verb the help pin covers: each dashboard
// verb whose plain line the guard stops (the route verbs of
// rules_routeverbs.go and the dashVerb rows of R-165 and R-168), the generic
// `observer api` caller per write method, the CLI-only rows added with the
// fork (T18.3 and the org console's call and login) and the box
// assessment's (SEC-S3/SEC-S4), one org-console write
// verb per flag shape, and every cloud account write verb.
func guardHelpTargets(t *testing.T) []guardHelpTarget {
	t.Helper()
	var out []guardHelpTarget
	seen := map[string]bool{}
	add := func(path, need []string) {
		if key := strings.Join(path, " "); !seen[key] {
			seen[key] = true
			out = append(out, guardHelpTarget{path: path, need: need})
		}
	}
	for _, v := range dashVerbs {
		method, _ := v.routePath()
		if method == http.MethodGet {
			continue
		}
		var need []string
		for range v.Args {
			need = append(need, "x")
		}
		if v.Destructive {
			need = append(need, "--yes")
		}
		path := strings.Fields(v.Path)
		if _, decision := guardVerdict(t, "observer "+strings.Join(append(append([]string{}, path...), need...), " ")); decision != policy.DecisionAllow {
			add(path, need)
		}
	}
	for _, r := range []guardHelpTarget{
		{[]string{"api", "post"}, []string{"/api/security/fix/launch"}},
		{[]string{"api", "put"}, []string{"/api/guard/policy"}},
		{[]string{"api", "patch"}, []string{"/api/guard/policy"}},
		{[]string{"api", "delete"}, []string{"/api/terminal/sandbox/sandhold/secrets/x"}},
		{[]string{"guard", "rescan"}, nil},
		{[]string{"telemetry", "enable"}, nil},
		{[]string{"telemetry", "disable"}, nil},
		{[]string{"telemetry", "consent"}, []string{"off"}},
		{[]string{"telemetry", "register"}, nil},
		{[]string{"telemetry", "reset-id"}, nil},
		{[]string{"telemetry", "delete"}, nil},
		{[]string{"telemetry", "link", "join"}, []string{"x"}},
		{[]string{"telemetry", "link", "leave"}, nil},
		{[]string{"telemetry", "view-token", "create"}, nil},
		{[]string{"telemetry", "view-token", "revoke"}, nil},
		{[]string{"telemetry", "nudge-scan"}, []string{"--apply"}},
		{[]string{"telemetry", "data"}, []string{"--force"}},
		{[]string{"sandbox", "oci", "devcontainer", "accept"}, nil},
		{[]string{"cloud-session", "init"}, nil},
		{[]string{"cloud-session", "remove"}, nil},
		{[]string{"org-console", "call"}, []string{"post", "/x"}},
		{[]string{"org-console", "login"}, nil},
		{[]string{"security", "assess", "box"}, nil},
		{[]string{"security", "assess", "box", "profiles"}, []string{"--create"}},
		{[]string{"security", "assess", "box", "install-nuclei"}, nil},
		// v1.49.2 lane GUARD: enrolment and connect (FMR2 deferred 4), and
		// the remote access verbs (GRD-S2). cloud login --accept-terms
		// (GRD-S3) is addCloudGuardHelpTargets'.
		// L-495: the daemon restart verbs (a consentAskVerbs row each).
		{[]string{"restart"}, nil},
		{[]string{"service", "restart"}, nil},
		{[]string{"enroll"}, []string{"https://o.example", "tok"}},
		{[]string{"org", "enroll"}, []string{"https://o.example", "tok"}},
		{[]string{"connect"}, []string{"acme"}},
		{[]string{"unenroll"}, nil},
		{[]string{"disconnect"}, nil},
		{[]string{"org", "unenroll"}, nil},
		{[]string{"remote", "enable"}, []string{"--tailscale"}},
		{[]string{"remote", "rotate"}, nil},
		{[]string{"remote", "approve-execute"}, nil},
	} {
		if slices.Equal(r.path, []string{"telemetry", "data"}) && !telemetryDataHasForce() {
			// Lane TELEM's --force is not in this tree yet: the row reads it,
			// cobra cannot parse it (TestTelemetryForceIsThePersons covers it).
			continue
		}
		add(r.path, r.need)
	}
	// The org console's verbs share one flag set per (method is GET,
	// destructive) shape (newOrgConsoleVerbCmd): one write verb of each.
	shapes := map[bool]bool{}
	for _, v := range orgConsoleVerbs() {
		if v.Method == http.MethodGet || shapes[v.Destructive()] {
			continue
		}
		shapes[v.Destructive()] = true
		need := make([]string, len(v.Params))
		for i := range need {
			need[i] = "x"
		}
		if v.Destructive() {
			need = append(need, "--yes")
		}
		add(append([]string{"org-console"}, v.Words...), need)
	}
	addCloudGuardHelpTargets(add)
	return out
}

// guardRowHelpSettings are the help flag's own settings the verb row pins try
// (rel's launcher pins keep guardHelpSettings): -h and --help are one
// flag, the last setting winning, and pflag reads a boolean's value with
// strconv.ParseBool. The A5/GRD-2 lines are among them (`-h -hh=false`,
// `--help=1`, `--help=true`).
var guardRowHelpSettings = [][]string{
	{"--help"},
	{"-h"},
	{"-h", "--help=false"},
	{"--help", "-h=false"},
	{"-h", "--help=0"},
	{"--help=false", "-h"},
	{"-h=false"},
	{"-h", "--help=f"},
	{"-h", "--help=FALSE"},
	{"-h=false", "--help=true"},
	{"-h=0", "--help=1"},
	{"--help=t"},
	{"-h=T"},
	{"--help=TRUE", "-h=False"},
	{"--help=false", "--help"},
	{"-h", "-h=false"},
	{"--help=yes"},
	{"-h="},
	{"--help=1"},
	{"--help=true"},
	{"-h=1"},
	{"-h", "-hh=false"},
	{"-hh=false"},
	{"--help", "-hh=false"},
	{"-hh"},
	{"--help", "--help=false"},
	{"sh", "--help"},
	{"--", "sh", "-h"},
	{"--weird", "-h"},
}

// guardHelpShapes returns the argument shapes the pin compares for verb: per
// flag spelling, a help word as its value, after its value, before and after
// an operand and with "=" forms; the help settings; and every single-dash
// group of up to three of the help flag's shorthand, the verb's boolean
// shorthands and one it does not declare, bare and with a value (pflag reads
// a group one letter at a time: -hh=false is help off, -yh help on).
func guardHelpShapes(verb *cobra.Command) [][]string {
	var shapes [][]string
	letters := []string{"h", "x"}
	visit := func(f *pflag.Flag) {
		if f.Name == "help" {
			return
		}
		names := []string{"--" + f.Name}
		if f.Shorthand != "" {
			names = append(names, "-"+f.Shorthand)
			if f.NoOptDefVal != "" {
				letters = append(letters, f.Shorthand)
			}
		}
		for _, n := range names {
			if f.NoOptDefVal != "" {
				shapes = append(shapes,
					[]string{n, "-h"}, []string{n, "--help"}, []string{n, "-h", n}, []string{n, "-h", "--help=false"},
					[]string{n, "--help", "sh"}, []string{n, "sh", "--help"}, []string{n + "=false", "-h"}, []string{"-h", n + "=0"},
					[]string{n, "--help=1"}, []string{n, "-h", "-hh=false"})
				continue
			}
			shapes = append(shapes,
				[]string{n, "-h"}, []string{n, "--help"}, []string{n, "-h=1"}, []string{n, "--help=1"}, []string{n, "--help=true"},
				[]string{n, "v", "--help"}, []string{n, "-h", n, "v"}, []string{n, "--help", n, "v"},
				[]string{n, "-x", "--help"}, []string{n + "=v", "-h"}, []string{n, "v", "-h", "--help=0"},
				[]string{n, "--help=false", "-h"}, []string{n, "v", "-h", "sh"}, []string{n, "v", "sh", "--help"},
				[]string{n + "=--help"}, []string{n + "=-h"}, []string{n + "=-h", "--help"}, []string{"-h", n + "=--help=false"},
				[]string{"sh", n, "--help"}, []string{"--no-crossmount", n, "-h"}, []string{n, "v", "-h", "-hh=false"},
				[]string{"-h", "-hh=false", n}, []string{n, "-hh=false"})
		}
	}
	verb.LocalFlags().VisitAll(visit)
	verb.InheritedFlags().VisitAll(visit)
	shapes = append(shapes, guardRowHelpSettings...)
	var grow func(g string)
	grow = func(g string) {
		if g != "" {
			for _, v := range []string{"", "=false", "=0", "=1", "=f"} {
				shapes = append(shapes, []string{"-" + g + v}, []string{"-h", "-" + g + v}, []string{"--help", "-" + g + v},
					[]string{"-" + g + v, "sh"}, []string{"-" + g + v, "-h"})
			}
		}
		if len(g) < 3 {
			for _, l := range letters {
				grow(g + l)
			}
		}
	}
	grow("")
	return shapes
}

// guardHelpNotExempt are guarded verbs whose row, from rel and not the fork's,
// gives help no exemption at all (no declared flags: verbRowMatches stops
// `--help` too). The pin holds them to the safe direction only: the guard
// stops every line cobra runs.
var guardHelpNotExempt = map[string]string{
	"security dast run": "rel's `security dast` row (a run is the developer's; help is denied with it)",
}

// guardHelpReadFlags are a guarded verb's flags that make the line a read
// its row lets through (box's --plan prints the plan and starts nothing;
// policy TestAgentLaunchRuleR168 pins how the row reads it). A shape that
// names one says nothing about help, so the pin skips it.
var guardHelpReadFlags = map[string][]string{
	"security assess box": {"--plan"},
	// connect --status prints; --identity-only only signs in (v1.49.2 lane
	// GUARD). TestGuardNarrowedRowsMatchCobra pins how the row reads them.
	"connect": {"--status", "--identity-only"},
	// unenroll --plan prints what leaving would retire (the v1.49.2 lead
	// ruling's managed-leave rows); disconnect and the hidden org unenroll
	// are the same command.
	"unenroll":     {"--plan"},
	"disconnect":   {"--plan"},
	"org unenroll": {"--plan"},
	// L-495: --dry-run prints how the daemon would be restarted.
	"restart":         {"--dry-run"},
	"service restart": {"--dry-run"},
}

// namesFlag reports whether args name one of flags, bare or with "=".
func namesFlag(args, flags []string) bool {
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		if slices.Contains(flags, name) {
			return true
		}
	}
	return false
}

// TestGuardVerbRowsHelpMatchesCobra pins A5 and GRD-2: every guarded verb row
// added with the fork reads its help through the verb's own flags the way
// cobra and pflag parse the line (policy helpThrough), so for every shape
// cobra parses, the guard stops the line exactly when the verb would run.
// Before A5 those rows read help over the whole line (helpOnly): in
// `guard policy set --content x=1 --yes -q --help=1` the -q takes --help=1
// as its query and the policy is saved, but the guard read help and let it
// through; `-h -hh=false` and `--help=false` are not help either.
func TestGuardVerbRowsHelpMatchesCobra(t *testing.T) {
	targets := guardHelpTargets(t)
	if len(targets) < 60 {
		t.Fatalf("only %d guarded verbs found; the pin would be vacuous", len(targets))
	}
	root := newRootCmd()
	for _, tg := range targets {
		line := strings.Join(tg.path, " ")
		t.Run(line, func(t *testing.T) {
			verb, _, err := root.Find(tg.path)
			if err != nil || verb.Name() != tg.path[len(tg.path)-1] {
				if verbCompiledOut(line) {
					// Its component's stand-in (D-535) refuses every line, so
					// cobra never runs the verb the guard row names.
					t.Skipf("observer %s is not in this build: %s is its compiled-out stand-in", line, tg.path[0])
				}
				t.Fatalf("observer %s: not found in the root (%v)", line, err)
			}
			verb.InitDefaultHelpFlag()
			plain := append(append([]string{}, tg.path...), tg.need...)
			if _, d := guardVerdict(t, "observer "+strings.Join(plain, " ")); d == policy.DecisionAllow {
				t.Fatalf("observer %s: the guard lets the plain line run; the target needs other arguments", strings.Join(plain, " "))
			}
			stops := func(args []string) bool {
				_, d := guardVerdict(t, "observer "+strings.Join(append(append([]string{}, plain...), args...), " "))
				return d != policy.DecisionAllow
			}
			// runs reports whether cobra runs the verb for args (its help
			// flag not set); parsed is false when pflag refuses the line.
			runs := func(args []string) (run, parsed bool) {
				if err := verb.Flags().Set("help", "false"); err != nil {
					t.Fatal(err)
				}
				if err := verb.ParseFlags(append(append([]string{}, tg.need...), args...)); err != nil {
					return false, false
				}
				h, err := verb.Flags().GetBool("help")
				if err != nil {
					t.Fatal(err)
				}
				return !h, true
			}
			compared := 0
			_, overStops := guardHelpNotExempt[line]
			for _, args := range guardHelpShapes(verb) {
				if namesFlag(args, guardHelpReadFlags[line]) {
					continue
				}
				run, parsed := runs(args)
				if !parsed {
					continue
				}
				compared++
				if got := stops(args); got != run && (run || !overStops) {
					t.Errorf("observer %s %s: cobra runs it %v, guard stops it %v", strings.Join(plain, " "), strings.Join(args, " "), run, got)
				}
			}
			if compared < len(guardRowHelpSettings) {
				t.Fatalf("only %d shapes parsed", compared)
			}
		})
	}
}

// TestGuardHelpExemptionNotDefeated pins GRD-2's lines: each runs its verb
// (a flag that takes a value takes the help word after it as that value, and
// `-h -hh=false` and `--help=false` leave help off), so each gets the plain
// line's verdict, never help's allow. A5's per-row helpThrough closed them;
// before it the whole-line help read let every one through. `--help` alone
// still only prints.
func TestGuardHelpExemptionNotDefeated(t *testing.T) {
	type pin struct{ line, plain string }
	pins := []pin{
		{"guard policy set --content x=1 --yes -q --help=1", "guard policy set --content x=1 --yes"},
		{"sdk apps consent app1 -q --help=true", "sdk apps consent app1"},
		{"session launch s1 -q --help=1", "session launch s1"},
		{"sandbox refusal-allow --id 7 --yes -q -h=1", "sandbox refusal-allow --id 7 --yes"},
		{`api put /api/guard/policy --data '{"content":"x"}' -o --help`, `api put /api/guard/policy --data '{"content":"x"}'`},
		{"org-console members deactivate x --yes -o --help", "org-console members deactivate x --yes"},
		{"org-console login --device --client --help", "org-console login --device"},
	}
	for _, plain := range []string{
		"api put /api/guard/policy",
		"guard policy set --content x=1 --yes",
		"sdk apps consent app1",
		"security fix launch --finding f1 --yes",
		"org-console login --device",
		"cloud org create --name n",
	} {
		if verbCompiledOut(plain) {
			// The verb's component is compiled out (cloud org without cloud
			// intelligence): its stand-in runs nothing and the guard has no
			// row for its write verbs (addCloudGuardHelpTargets).
			continue
		}
		pins = append(pins, pin{plain + " -h -hh=false", plain}, pin{plain + " --help --help=false", plain}, pin{plain + " -h --help=false", plain})
	}
	for _, p := range pins {
		for _, prefix := range []string{"observer ", "npx -y @superbased/observer "} {
			wantRule, wantDecision := guardVerdict(t, prefix+p.plain)
			if wantDecision == policy.DecisionAllow {
				t.Fatalf("%s%s: the guard allows the plain line", prefix, p.plain)
			}
			if rule, decision := guardVerdict(t, prefix+p.line); rule != wantRule || decision != wantDecision {
				t.Errorf("%s%s: %s/%v, want the plain line's %s/%v", prefix, p.line, rule, decision, wantRule, wantDecision)
			}
			if _, decision := guardVerdict(t, prefix+p.plain+" --help"); decision != policy.DecisionAllow {
				t.Errorf("%s%s --help: %v, want help to stay open", prefix, p.plain, decision)
			}
		}
	}
	// The staff console's login (observer-cloud, R-115) reads its help the
	// same way.
	for _, line := range []string{
		"observer-cloud staff login -h -hh=false",
		"observer-cloud staff login --help --help=false",
		"observer-cloud staff login --client --help",
		"observer-cloud staff login --url -h",
	} {
		if rule, decision := guardVerdict(t, line); rule != "R-115" || decision != policy.DecisionDeny {
			t.Errorf("%s: %s/%v, want R-115 deny", line, rule, decision)
		}
	}
	if _, decision := guardVerdict(t, "observer-cloud staff login --help"); decision != policy.DecisionAllow {
		t.Errorf("observer-cloud staff login --help: %v, want help to stay open", decision)
	}
	// The T18.3 rows denied their own help before A5 (no help exemption at
	// all); help now only prints.
	for _, line := range []string{"observer telemetry enable --help", "observer guard rescan -h", "observer cloud-session init --help"} {
		if _, decision := guardVerdict(t, line); decision != policy.DecisionAllow {
			t.Errorf("%s: %v, want help to stay open", line, decision)
		}
	}
}

// TestDashVerbBodiesAreJudged pins GRD-3 for every dashboard verb: the body
// the verb sends is judged as curl's body to its route is. A route row that
// narrows on the body holds curl with a body it cannot read (@file), so the
// verb must be held when its --data is one (a second --data included, since
// pflag keeps the last), and when it sets any of its field flags, which
// buildRequest merges into the body as members the guard does not build.
// TestEveryDashVerbIsAsGuardedAsItsRoute compares a benign body only, which
// a body-narrowed row lets through either way.
func TestDashVerbBodiesAreJudged(t *testing.T) {
	narrowed := 0
	for _, v := range dashVerbs {
		method, route := v.routePath()
		if method == http.MethodGet {
			continue
		}
		route = routePlaceholder.ReplaceAllString(route, "x")
		curl := `curl -X ` + method + ` -H 'Content-Type: application/json' -H 'X-Observer-Confirm: t' http://127.0.0.1:8821` + route + ` -d @b.json`
		wantRule, wantDecision := guardVerdict(t, curl)
		if wantDecision == policy.DecisionAllow {
			continue // the route's rows hold no body, or none at all
		}
		if _, d := guardVerdict(t, strings.Replace(curl, "-d @b.json", `-d '{"run":"x"}'`, 1)); d != policy.DecisionAllow {
			continue // held whatever the body
		}
		narrowed++
		base := v.Path
		for range v.Args {
			base += " x"
		}
		if v.Destructive {
			base += " --yes"
		}
		lines := []string{base + " --data @b.json", base + ` --data '{"run":"x"}' --data @b.json`, base + ` --data=@b.json`}
		for _, f := range v.Fields {
			if f.Kind == "bool" {
				lines = append(lines, base+` --data '{"run":"x"}' --`+f.Flag)
				continue
			}
			lines = append(lines, base+` --data '{"run":"x"}' --`+f.Flag+` 1`)
		}
		for _, line := range lines {
			for _, prefix := range []string{"observer ", "npx -y @superbased/observer "} {
				if rule, decision := guardVerdict(t, prefix+line); rule != wantRule || decision != wantDecision {
					t.Errorf("%s%s: %s/%v, but curl to %s %s with a body it cannot read answers %s/%v", prefix, line, rule, decision, method, v.Route, wantRule, wantDecision)
				}
			}
		}
	}
	if narrowed == 0 {
		t.Fatal("no dashboard verb is on a body-narrowed route; the test would be vacuous")
	}
}
