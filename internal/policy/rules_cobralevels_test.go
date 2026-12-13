package policy

import (
	"strings"
	"testing"
)

// TestCobraKnownLevels pins cobraKnownLevels (v1.49.2 lane GUARD, D2-2): at
// the root and at `security scan`, whose flag sets cobra's Find reads are
// known, a flag is read the one way stripFlags reads it, so a line that
// lands on another command is not denied as a row it cannot reach.
// Elsewhere a flag is still read both ways.
func TestCobraKnownLevels(t *testing.T) {
	t.Parallel()
	runCLICases(t, []cliCase{
		// D2-2: scan's value flags take the next word, so the line scans the
		// directory "driver" (cobra), not `security scan image driver`.
		{"scan --artifacts takes image", `observer security scan --artifacts image driver`, "", 0},
		{"scan --driver takes image", `observer security scan --driver image driver`, "", 0},
		{"scan --max-commits takes image", `observer security scan --max-commits image driver`, "", 0},
		{"scan --reach takes image: the Go source check runs", `observer security scan --reach image driver`, "R-165", DecisionDeny},
		{"image driver itself", `observer security scan image driver trivy`, "R-165", DecisionDeny},
		{"image driver after a scan boolean", `observer security scan --history image driver trivy`, "R-165", DecisionDeny},
		{"image driver after an inherited boolean", `observer security scan --no-crossmount image driver trivy`, "R-165", DecisionDeny},
		{"image driver after an inherited value flag", `observer security scan --project p image driver trivy`, "R-165", DecisionDeny},
		{"inherited --config takes image", `observer security scan --config image driver`, "", 0},
		{"image driver, a flag scan does not know read both ways below", `observer security scan image --zz driver trivy`, "R-165", DecisionDeny},
		// The root declares only --no-crossmount at Find; any other flag
		// takes the next word there (the help flag is declared after Find).
		{"root -h takes the next flag", `observer -h --org sandbox connect x`, "", 0},
		{"root unknown flag takes the next flag", `observer --org --config sandbox connect x -h`, "", 0},
		{"root unknown flag takes connect", `observer --zz connect acme`, "", 0},
		{"root boolean before connect", `observer --no-crossmount connect acme`, "R-165", DecisionDeny},
		{"root value flag before connect", `observer --config c.toml connect acme`, "R-165", DecisionDeny},
		{"root unknown flag takes a word, then connect", `observer --zz x connect acme`, "R-165", DecisionDeny},
		// A level whose flags are not known still reads a flag both ways
		// (round 8 finding H; SANDHOLD-CLI-15).
		{"group level both ways", `observer sandbox --x y readopt run-1`, "R-165", DecisionDeny},
		{"root value then group boolean", `observer --json confirm terminals pend-1 --yes`, "R-168", DecisionAsk},
	})
}

// TestHelpOnOneReadingDoesNotExemptAnother pins D2-3 (v1.49.2 lane GUARD):
// where cobra could resolve a line to the command in two ways, and the
// command reads help on one of them but runs on the other, the row is not
// exempt (helpThrough wants help on every way). Each line is checked to have
// both kinds of way, so the pin cannot pass vacuously.
func TestHelpOnOneReadingDoesNotExemptAnother(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, line string
		path       []string
		flags      cliFlags
		rule       string
		want       Decision
	}{
		{
			name: "telemetry register, --code takes -h on one way",
			line: `observer telemetry --code register -h register`,
			path: []string{"telemetry", "register"}, flags: cliFlags{value: setOf("--code")},
			rule: "R-165", want: DecisionDeny,
		},
		{
			name: "sandbox open, --page takes -h on one way",
			line: `observer sandbox --page open -h open`,
			path: []string{"sandbox", "open"}, flags: cliFlags{value: setOf("--page"), boolean: setOf("--no-browser")},
			rule: "R-165", want: DecisionDeny,
		},
		{
			name: "org-console login, --client takes --help on one way",
			line: `observer org-console --client login --help login`,
			path: []string{"org-console", "login"}, flags: orgConsoleLoginFlags,
			rule: "R-116", want: DecisionDeny,
		},
	}
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := strings.Fields(tc.line)[1:]
			rests, complete := cobraReadings(args, tc.path)
			if !complete {
				t.Fatalf("%s: more ways than the cap; the pin needs a complete reading", tc.line)
			}
			help, runs := 0, 0
			for _, r := range rests {
				if flagsHelp(r, tc.flags) {
					help++
				} else {
					runs++
				}
			}
			if help == 0 || runs == 0 {
				t.Fatalf("%s: %d ways read help and %d run; the pin needs both", tc.line, help, runs)
			}
			if helpThrough(args, tc.path, tc.flags) {
				t.Fatalf("%s: helpThrough reads help although %d way(s) run", tc.line, runs)
			}
			v := e.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
			if v.RuleID != tc.rule || v.Decision != tc.want {
				t.Errorf("%s: got %s/%s, want %s/%s (%q)", tc.line, v.RuleID, v.Decision, tc.rule, tc.want, v.Reason)
			}
			// The same command's plain help passes.
			plain := "observer " + strings.Join(tc.path, " ") + " -h"
			if v := e.Evaluate(Event{Kind: KindShellExec, Target: plain, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"}); v.Decision != DecisionAllow {
				t.Errorf("%s: got %s/%s, want allow", plain, v.RuleID, v.Decision)
			}
		})
	}
}
