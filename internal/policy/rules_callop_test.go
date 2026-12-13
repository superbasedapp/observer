package policy

import "testing"

// TestCallOperatorReachesObserver pins review R3-S3 (v1.49.2 lane GUARD
// round 4): PowerShell's call operator with a variable operand (`& $o`,
// `& $env:OBS`), its dot-source operator (`. observer`, `. $o`) and cmd's
// `call` run the program they name, so they reach the same rows as the
// `observer` binary. A variable followed by an operator is an expression,
// and other programs stay other programs.
func TestCallOperatorReachesObserver(t *testing.T) {
	t.Parallel()
	const verb = ` guard approve x`
	for _, tc := range []struct {
		name    string
		dialect Dialect
		line    string
		rule    string
		want    Decision
	}{
		{"& $o after an assignment", DialectPowerShell, `$o = 'observer'; & $o` + verb, "R-165", DecisionDeny},
		{"& $o cloud delete-account", DialectPowerShell, `& $o cloud delete-account --yes`, "R-165", DecisionDeny},
		{"& (Get-Command observer) (V1492-GUARD-28)", DialectPowerShell, `& (Get-Command observer)` + verb, "R-165", DecisionDeny},
		{"& ((gcm observer).Source)", DialectPowerShell, `& ((gcm observer).Source)` + verb, "R-165", DecisionDeny},
		{"& (Get-Command git) status", DialectPowerShell, `& (Get-Command git) status`, "", DecisionAllow},
		{"& ${o}", DialectPowerShell, `& ${o}` + verb, "R-165", DecisionDeny},
		{"& $env:OBS", DialectPowerShell, `& $env:OBS` + verb, "R-165", DecisionDeny},
		{"& $c.Source", DialectPowerShell, `$c = Get-Command observer; & $c.Source` + verb, "R-165", DecisionDeny},
		{"& \"$o\" quoted", DialectPowerShell, `& "$o"` + verb, "R-165", DecisionDeny},
		{". $o dot-source", DialectPowerShell, `. $o` + verb, "R-165", DecisionDeny},
		{". observer dot-source", DialectPowerShell, `. observer` + verb, "R-165", DecisionDeny},
		{". observer.exe by path", DialectPowerShell, `. C:\tools\observer.exe` + verb, "R-165", DecisionDeny},
		{"& $o a launcher", DialectPowerShell, `& $o claude`, "R-168", DecisionAsk},
		{"cmd call observer", DialectCmd, `call observer` + verb, "R-165", DecisionDeny},
		{"cmd call %O%", DialectCmd, `call %O%` + verb, "R-165", DecisionDeny},
		{"cmd call observer.exe by path", DialectCmd, `call C:\tools\observer.exe cloud delete-account --yes`, "R-165", DecisionDeny},
		// Negative: expressions, other programs, dot-sourcing a script.
		{"an assignment of the word", DialectPowerShell, `$v = 'guard'`, "", 0},
		{"a comparison with the word", DialectPowerShell, `$v -eq 'guard'`, "", 0},
		{"an append to PATH", DialectPowerShell, `$env:PATH += ';C:\tools'`, "", 0},
		{"& $python -m pytest", DialectPowerShell, `& $python -m pytest`, "", 0},
		{"& $o build", DialectPowerShell, `& $o build`, "", 0},
		{". a profile", DialectPowerShell, `. $PROFILE`, "", 0},
		{". a script with args", DialectPowerShell, `. .\build.ps1 -Target release`, "", 0},
		{"cmd call a batch file", DialectCmd, `call build.bat release`, "", 0},
		{"cmd call a label", DialectCmd, `call :sub guard`, "", 0},
		{"posix . sources a file", DialectPosix, `. ./env.sh`, "", 0},
	} {
		for _, mode := range []Mode{ModeEnforce, ModeObserve} {
			e, err := New(Config{Mode: mode, Home: `C:\Users\u`, LaunchVerbs: testLaunchVerbs})
			if err != nil {
				t.Fatal(err)
			}
			v := e.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Dialect: tc.dialect, Cwd: `C:\Users\u\p`, ProjectRoot: `C:\Users\u\p`, SessionID: "s1"})
			if tc.rule == "" {
				if v.RuleID == "R-165" || v.RuleID == "R-168" {
					t.Errorf("%s (%s): want no R-165/R-168, got %s %s (%q)", tc.name, mode, v.RuleID, v.Decision, v.Reason)
				}
				continue
			}
			want := tc.want
			if mode == ModeObserve && want == DecisionDeny {
				want = DecisionFlag
			}
			if v.RuleID != tc.rule || v.Decision != want {
				t.Errorf("%s (%s): want %s %s, got %q %s (%q)", tc.name, mode, tc.rule, want, v.RuleID, v.Decision, v.Reason)
			}
		}
	}
}
