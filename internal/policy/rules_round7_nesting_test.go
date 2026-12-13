package policy

import (
	"strings"
	"testing"
	"time"
)

// TestPowerShellExpressionNestingIsLinear pins review R6-M6 (v1.49.2 lane
// GUARD round 7). An array subexpression, a negation or a cast keeps its
// text on the line while its pipeline is read as one more line, and each
// level used to read every level inside it again: `@(@(...))` 35 deep took
// 7.7 s, and 200 deep never returned. Now each pipeline is read once, so
// 200 levels of every opener return well inside a tight deadline. A line
// that deep is past the unwrap bound, so it is unanalyzed (R-157 deny),
// as `$(...)` that deep is. The statement forms R6-M2 reads (hash entry
// values, throw, exit, foreach collections) are held to the same deadline;
// they are read at the same depth, except a hash value that is itself an
// assignment, which holds every word after it and is read one level down.
func TestPowerShellExpressionNestingIsLinear(t *testing.T) {
	t.Parallel()
	deadline := time.Second
	if raceDetectorOn {
		deadline = 10 * time.Second
	}
	e, err := New(Config{Mode: ModeEnforce, Home: `C:\Users\u`, LaunchVerbs: testLaunchVerbs})
	if err != nil {
		t.Fatal(err)
	}
	const depth = 200
	// want is the verdict 200 levels get: R-157 deny past the unwrap
	// bound, or "" (allow) where each level is read at the same depth.
	forms := []struct{ name, open, close, want string }{
		{"array subexpression", "@(", ")", "R-157"},
		{"negation", "!(", ")", "R-157"},
		{"-not", "-not(", ")", "R-157"},
		{"cast", "[void](", ")", "R-157"},
		{"type literal", "[string[]](", ")", "R-157"},
		{"assigned subexpression", "$r = @(", ")", "R-157"},
		{"subexpression in a substitution", "@($(", "))", "R-157"},
		{"argument in a subexpression", "@(Write-Output (", "))", "R-157"},
		// Round 7, R6-M2's statement forms.
		{"hash entries", "@{ a = ", " }", ""},
		{"hash entries glued", "@{a=", "}", ""},
		{"hash entries assigned", "@{ a = $x = ", " }", "R-157"},
		{"hashes side by side", "Write-Output @{a = 1} ", "", ""},
		{"throw", "throw ", "", ""},
		{"exit", "exit ", "", ""},
		{"foreach collections", "foreach ($i in ", ") {}", ""},
	}
	for _, f := range forms {
		line := strings.Repeat(f.open, depth) + "Get-Date" + strings.Repeat(f.close, depth)
		done := make(chan Verdict, 1)
		start := time.Now()
		go func() {
			done <- e.Evaluate(Event{
				Kind: KindShellExec, Target: line, Dialect: DialectPowerShell,
				Cwd: `C:\Users\u\proj`, ProjectRoot: `C:\Users\u\proj`, SessionID: "s1",
			})
		}()
		select {
		case v := <-done:
			if d := time.Since(start); d > deadline {
				t.Errorf("%s, %d deep: %v, want under %v", f.name, depth, d, deadline)
			}
			if want := map[bool]Decision{true: DecisionDeny, false: DecisionAllow}[f.want != ""]; v.RuleID != f.want || v.Decision != want {
				t.Errorf("%s, %d deep: %q %s, want %q %s", f.name, depth, v.RuleID, v.Decision, f.want, want)
			}
		case <-time.After(deadline):
			t.Fatalf("%s, %d deep: no verdict within %v", f.name, depth, deadline)
		}
	}
}

// TestNestedExpressionsAreStillRead pins the other side of R6-M6: a
// command at every level of a nested expression, substitution or
// parenthesised argument is still read, once, by the level that holds it.
func TestNestedExpressionsAreStillRead(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	ps := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPowerShell, line, rule, d}
	}
	deny := DecisionDeny
	runStmtCases(t, []stmtCase{
		ps("two arrays", `@(@(`+approve+`))`, "R-165", deny),
		ps("three arrays", `Write-Output @(@(@(`+approve+`)))`, "R-165", deny),
		ps("array in a cast", `[void](@(`+approve+`))`, "R-165", deny),
		ps("negated array", `!(@(`+approve+`))`, "R-165", deny),
		ps("substitution in an array", `@(Write-Output $(`+approve+`))`, "R-165", deny),
		ps("argument in an array", `@(Write-Output (`+approve+`))`, "R-165", deny),
		ps("array in an argument in an array", `@(Write-Output (@(`+approve+`)))`, "R-165", deny),
		ps("outer level, inner level benign", `@(`+approve+`; @(Get-Date))`, "R-165", deny),
		ps("inner level, outer level benign", `@(Get-Date; @(`+approve+`))`, "R-165", deny),
		ps("removal two deep", `@(@(Remove-Item -Recurse -Force ~))`, "R-101", deny),
		ps("benign nesting", `@(@(@(Get-Date)))`, "", DecisionAllow),
		ps("benign substitution in an array", `@(Write-Output $(Get-Date))`, "", DecisionAllow),
	})
}
