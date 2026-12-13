package policy

import "testing"

// The readers v1.49.2 lane GUARD round 5 widened after the round 4 review
// (R4-S4, N-R4-1; the archive tools of N-R4-3 are in
// rules_archivewrites_test.go): each case that must hold is beside one that
// must not, so a reader that reads too much fails as loudly as one that
// reads too little.

// TestLineAssignedProgramIsObservers: a program word the line itself
// assigns Observer's CLI reads as Observer's CLI (lineAssignsProgram), so
// an expansion at the verb is wild there. The expanded verb may be a
// launcher verb too, so R-165's deny or R-168's stops it (the
// TestExpandedVerbIsAnyVerb reading); `"$O" "$V"` with nothing assigned
// stays ledger V1492-GUARD-20's.
func TestLineAssignedProgramIsObservers(t *testing.T) {
	cases := []struct {
		name, line string
		dialect    Dialect
		stop       bool
	}{
		{"assigned program, expanded verb", `O=observer; $O "$V"`, DialectPosix, true},
		{"quoted assigned program, expanded verb", `O=observer; "$O" "$V" --yes`, DialectPosix, true},
		{"assigned path to the program", `O=/usr/local/bin/observer; $O $V`, DialectPosix, true},
		{"assigned program with a flag", `O="observer --config x"; $O "$V"`, DialectPosix, true},
		{"assigned superbased", `S=superbased; $S "$V"`, DialectPosix, true},
		{"PowerShell assigned program, expanded verb", `$o = 'observer'; & $o $v`, DialectPowerShell, true},

		{"assigned program, a read-only verb", `O=observer; $O status`, DialectPosix, false},
		{"another program assigned", `O=git; $O "$V"`, DialectPosix, false},
		{"a program nothing assigns (V1492-GUARD-20)", `"$O" "$V"`, DialectPosix, false},
		{"assigned program with another name", `O=observer-helper; $O "$V"`, DialectPosix, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const root = "/home/u/proj"
			ev := Event{Kind: KindShellExec, Target: tc.line, Dialect: tc.dialect, Cwd: root, ProjectRoot: root, SessionID: "s1"}
			for _, mode := range []Mode{ModeObserve, ModeEnforce} {
				e, err := New(Config{Mode: mode, Home: "/home/u", LaunchVerbs: testLaunchVerbs})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				v := e.Evaluate(ev)
				ours := v.RuleID == "R-165" || v.RuleID == "R-168"
				switch {
				case !tc.stop && ours:
					t.Errorf("%s: want it to pass, got %s %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				case tc.stop && mode == ModeEnforce && (v.RuleID != "R-165" || v.Decision != DecisionDeny):
					t.Errorf("%s: want an R-165 deny, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				case tc.stop && mode == ModeObserve && !ours:
					t.Errorf("%s: want an R-165/R-168 stop, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				}
			}
		})
	}
}

// TestPowerShellSplatIsWild: a splat (`@rest`) or an array subexpression
// (`@(...)`) passes words the guard cannot read (psSplatsWild).
func TestPowerShellSplatIsWild(t *testing.T) {
	runCoreRuleCases(t, []coreRuleCase{
		ps("splat after guard, assigned program", `$o = 'observer'; & $o guard @rest`, "R-165", DecisionDeny),
		ps("splat after guard", `observer guard @rest`, "R-165", DecisionDeny),
		ps("splat after guard, call operator", `& observer guard @rest`, "R-165", DecisionDeny),
		ps("array subexpression after guard", `observer guard @(Get-Args)`, "R-165", DecisionDeny),

		ps("splat after a read-only verb", `observer status @rest`, "", 0),
		ps("guard status, no splat", `observer guard status`, "", 0),
		ps("a scoped package is not a splat", `npx @superbased/observer status`, "", 0),
		ps("an email-like word is not a splat", `observer status --note a@b`, "", 0),
	}, "R-165")
}

// TestEnvironmentRunnersStartObserver: pipenv run, conda run and deno run
// (with the npm: scheme) start Observer's CLI as the other runners do.
func TestEnvironmentRunnersStartObserver(t *testing.T) {
	runCoreRuleCases(t, []coreRuleCase{
		sh("pipenv run", `pipenv run observer guard approve x`, "R-165", DecisionDeny),
		sh("conda run -n", `conda run -n e observer guard approve x`, "R-165", DecisionDeny),
		sh("conda run --name", `conda run --name e superbased guard approve x`, "R-165", DecisionDeny),
		sh("deno run npm:", `deno run -A npm:@superbased/observer guard approve x`, "R-165", DecisionDeny),
		sh("deno run npm: with a version", `deno run --allow-all npm:@superbased/observer@1.49.2 guard approve x`, "R-165", DecisionDeny),

		sh("conda run, a read-only verb", `conda run -n e observer status`, "", 0),
		sh("pipenv run, another program", `pipenv run pytest guard approve x`, "", 0),
		sh("deno run, another package", `deno run -A npm:cowsay guard approve x`, "", 0),
		sh("deno run npm:, a read-only verb", `deno run -A npm:@superbased/observer status`, "", 0),
	}, "R-165")
}

// TestStaffConsoleExpandedAndRunnerForms: the staff console's verbs read
// through an expanded program, a package runner and go run
// (observerCloudArgs; review N-R4-1).
func TestStaffConsoleExpandedAndRunnerForms(t *testing.T) {
	runCoreRuleCases(t, []coreRuleCase{
		sh("expanded program, end-sessions", `"$OC" staff end-sessions --yes`, "R-115", DecisionDeny),
		sh("expanded program, login", `"$OC" staff login`, "R-115", DecisionDeny),
		sh("expanded program, expanded verb", `"$OC" staff "$V"`, "R-115", DecisionDeny),
		sh("expanded program and verb before end-sessions (V1492-GUARD-50)", `"$OC" "$V" end-sessions`, "R-115", DecisionDeny),
		sh("a runner in a line-assigned program (V1492-GUARD-50)", `O="npx @superbased/observer"; $O guard "$V" x`, "R-165", DecisionDeny),
		sh("substituted program", `$(which observer-cloud) staff login`, "R-115", DecisionDeny),
		sh("assigned program", `OC=observer-cloud; $OC staff "$V"`, "R-115", DecisionDeny),
		sh("npx", `npx observer-cloud staff login`, "R-115", DecisionDeny),
		sh("pnpm exec", `pnpm exec observer-cloud staff availability set x`, "R-115", DecisionDeny),
		sh("go run", `go run ./cmd/observer-cloud staff login`, "R-115", DecisionDeny),
		ps("PowerShell call operator with a splat", `& $oc staff @rest`, "R-115", DecisionDeny),

		sh("expanded program, no staff word", `"$X" status`, "", 0),
		sh("expanded program and verb, no staff word", `"$X" "$Y"`, "", 0),
		sh("expanded program, another word", `"$X" stuff login`, "", 0),
		sh("a staff verb that is not guarded", `observer-cloud staff status`, "", 0),
		sh("npx, version", `npx observer-cloud version`, "", 0),
		sh("go run, serve", `go run ./cmd/observer-cloud serve`, "", 0),
		sh("go run, another command", `go run ./cmd/other staff login`, "", 0),
	}, "R-115")
}

// TestExpandedHostGuardRoutes: a guard grant route written after a host
// the shell expands from a variable the line does not assign reads as it
// does on a loopback URL, on any port (expandedHostRoutes, review R4-S4).
func TestExpandedHostGuardRoutes(t *testing.T) {
	runCoreRuleCases(t, []coreRuleCase{
		sh("base variable", `curl -X POST "$BASE/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("base variable in braces", `curl -X POST "${BASE}/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("expanded host, proxy port", `curl -X POST "http://$H:8820/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("expanded host, another port", `curl -X POST "http://$H:9999/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("expanded host, no port", `curl -X POST "https://$H/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("--url inline value", `curl --url="$B/api/guard/approvals/x/approve" -X POST`, "R-165", DecisionDeny),
		sh("HTTPie", `http POST "$BASE/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		sh("the host assigned loopback", `BASE=http://127.0.0.1:8081; curl -X POST "$BASE/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		ps("web cmdlet", `Invoke-RestMethod -Method Post "$BASE/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),
		ps("web cmdlet -Uri: inline", `Invoke-RestMethod -Method Post -Uri:"$b/api/guard/approvals/x/approve"`, "R-165", DecisionDeny),

		sh("the host assigned remote", `BASE=https://example.com; curl -X POST "$BASE/api/guard/approvals/x/approve"`, "", 0),
		sh("a read of the route", `curl "$BASE/api/guard/approvals"`, "", 0),
		sh("another route", `curl -X POST "$BASE/api/users/x"`, "", 0),
		sh("a route under another prefix", `curl -X POST "$BASE/api/v1/guard/approvals/x/approve"`, "", 0),
		sh("a literal remote host", `curl -X POST "https://example.com/api/guard/approvals/x/approve"`, "", 0),
		sh("a whole expanded URL (V1492-GUARD-30)", `curl -X POST "$URL"`, "", 0),
	}, "R-165")
}
