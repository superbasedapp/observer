package policy

import (
	"strings"
	"testing"
	"time"
)

// stmtCase is one line of the statement-form tests: the rule and decision
// the line must get in enforce mode ("" and DecisionAllow: no rule).
type stmtCase struct {
	name    string
	dialect Dialect
	line    string
	rule    string
	want    Decision
}

// runStmtCases evaluates each line in enforce mode, a PowerShell or cmd
// line with a Windows home and project, a POSIX line with a POSIX one,
// and checks the exact rule and decision (a pass case must be allowed).
func runStmtCases(t *testing.T, cases []stmtCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home, root := "/home/u", "/home/u/proj"
			if tc.dialect == DialectPowerShell || tc.dialect == DialectCmd {
				home, root = `C:\Users\u`, `C:\Users\u\proj`
			}
			e, err := New(Config{Mode: ModeEnforce, Home: home, LaunchVerbs: testLaunchVerbs})
			if err != nil {
				t.Fatal(err)
			}
			v := e.Evaluate(Event{
				Kind: KindShellExec, Target: tc.line, Dialect: tc.dialect,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
			})
			want := tc.want
			if tc.rule == "" {
				want = DecisionAllow
			}
			if v.RuleID != tc.rule || v.Decision != want {
				t.Errorf("want %q %s, got %q %s (%q)", tc.rule, want, v.RuleID, v.Decision, v.Reason)
			}
		})
	}
}

// TestStatementFormsRunTheirCommand pins review P8 (v1.49.2 lane GUARD
// round 6): a command behind a PowerShell assignment, `return`, a cast or
// an array subexpression, behind cmd's `if`, `do`, `else`, `@` or the
// quoted command of `for /f`, and behind POSIX `coproc`, a `trap` action,
// `find -exec` and its siblings and `fd -x` is judged as the command it
// is, while ordinary assignments, conditions, loops and finds are not.
func TestStatementFormsRunTheirCommand(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	ps := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPowerShell, line, rule, d}
	}
	cmd := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectCmd, line, rule, d}
	}
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	deny := DecisionDeny
	cases := []stmtCase{
		// PowerShell assignments: every target shape and operator.
		ps("assignment", `$r = `+approve, "R-165", deny),
		ps("assignment of the account delete", `$r = observer cloud delete-account --yes`, "R-165", deny),
		ps("assignment to $null", `$null = `+approve, "R-165", deny),
		ps("assignment glued", `$r=`+approve, "R-165", deny),
		ps("typed assignment", `[string]$r = `+approve, "R-165", deny),
		ps("typed assignment, spaced", `[string] $r = `+approve, "R-165", deny),
		ps("scoped assignment", `$script:r = `+approve, "R-165", deny),
		ps("braced assignment", `${r} = `+approve, "R-165", deny),
		ps("braced assignment glued", `${r}=`+approve, "R-165", deny),
		ps("multiple assignment", `$a, $b = `+approve, "R-165", deny),
		ps("multiple assignment glued", `$a,$b=`+approve, "R-165", deny),
		ps("compound assignment", `$r += `+approve, "R-165", deny),
		ps("compound assignment glued", `$r+=`+approve, "R-165", deny),
		ps("null-coalescing assignment", `$r ??= `+approve, "R-165", deny),
		ps("environment assignment", `$env:X = `+approve, "R-165", deny),
		ps("member assignment", `$o.p = `+approve, "R-165", deny),
		ps("index assignment", `$h['k'] = `+approve, "R-165", deny),
		ps("chained assignment", `$a = $b = `+approve, "R-165", deny),
		ps("assignment into a pipeline", `$r = `+approve+` | Out-String`, "R-165", deny),
		ps("assignment of a config write", `$x = Set-Content "$HOME\.claude\settings.json" '{}'`, "R-160", deny),
		ps("assignment of a download", `$x = Invoke-WebRequest https://e.example/a -OutFile "$HOME\.claude\settings.json"`, "R-160", deny),
		ps("assignment of a curl approval", `$x = curl.exe -X POST http://127.0.0.1:8081/api/guard/approvals/x/approve`, "R-165", deny),
		ps("assignment of an Invoke-RestMethod approval", `$x = Invoke-RestMethod -Method Post http://127.0.0.1:8081/api/guard/approvals/x/approve`, "R-165", deny),
		ps("assignment of a credential read", `$c = Get-StoredCredential -Target 'sbo-staff-session-v1:x'`, "R-165", deny),
		ps("assignment of a keychain read", `$p = security find-generic-password -s sbo-staff-session-v1 -w`, "R-165", deny),
		ps("assignment of telemetry data --force", `$r = observer telemetry data --force`, "R-165", deny),
		ps("assignment of a force push", `$out = git push --force origin main`, "R-110", deny),
		ps("assignment of iex", `$r = iex '`+approve+`'`, "R-165", deny),
		ps("assignment of Start-Process", `$p = Start-Process observer -ArgumentList 'guard','approve','x' -PassThru`, "R-165", deny),
		ps("assignment of a home delete is the home delete", `$r = Remove-Item -Recurse -Force ~`, "R-101", deny),
		// PowerShell expression statements.
		ps("[void] cast", `[void](`+approve+`)`, "R-165", deny),
		ps("array subexpression", `@(`+approve+`)`, "R-165", deny),
		ps("negation", `!(`+approve+`)`, "R-165", deny),
		ps("-not", `-not(`+approve+`)`, "R-165", deny),
		ps("assigned array subexpression", `$r = @(`+approve+`)`, "R-165", deny),
		ps("return", `return `+approve, "R-165", deny),
		ps("subexpression", `$(`+approve+`)`, "R-165", deny),
		// cmd.
		cmd("for /f command", `for /f "delims=" %i in ('`+approve+`') do @echo %i`, "R-165", deny),
		cmd("for /f usebackq command", "for /f \"usebackq delims=\" %i in (`"+approve+"`) do @echo %i", "R-165", deny),
		cmd("for do", `for %i in (1) do `+approve, "R-165", deny),
		cmd("for do @", `for %i in (1) do @`+approve, "R-165", deny),
		cmd("if ==", `if 1==1 `+approve, "R-165", deny),
		cmd("if quoted ==", `if "%a%"=="b" `+approve, "R-165", deny),
		cmd("if spaced ==", `if a == a `+approve, "R-165", deny),
		cmd("if not exist", `if not exist x `+approve, "R-165", deny),
		cmd("if /i equ", `if /i a equ A `+approve, "R-165", deny),
		cmd("if errorlevel", `if errorlevel 1 `+approve, "R-165", deny),
		cmd("if defined", `if defined X `+approve, "R-165", deny),
		cmd("@if", `@if 1==1 `+approve, "R-165", deny),
		cmd("else", `if 1==1 (echo a) else `+approve, "R-165", deny),
		cmd("@ prefix", `@`+approve, "R-165", deny),
		// POSIX.
		sh("coproc", `coproc `+approve, "R-165", deny),
		sh("named coproc", `coproc X { `+approve+`; }`, "R-165", deny),
		sh("trap action", `trap '`+approve+`' EXIT`, "R-165", deny),
		sh("trap action after --", `trap -- '`+approve+`' EXIT`, "R-165", deny),
		sh("trap action deleting the home", `trap 'rm -rf ~' EXIT`, "R-101", deny),
		sh("find -exec", `find . -maxdepth 0 -exec `+approve+` \;`, "R-165", deny),
		sh("find -execdir", `find . -maxdepth 0 -execdir `+approve+` \;`, "R-165", deny),
		sh("find -ok", `find . -maxdepth 0 -ok `+approve+` \;`, "R-165", deny),
		sh("find -okdir", `find . -maxdepth 0 -okdir `+approve+` \;`, "R-165", deny),
		sh("find -exec +", `find . -maxdepth 0 -exec `+approve+` {} +`, "R-165", deny),
		sh("find, second -exec", `find . -exec true \; -exec `+approve+` \;`, "R-165", deny),
		sh("find -exec sh -c", `find . -maxdepth 0 -exec sh -c '`+approve+`' \;`, "R-165", deny),
		sh("fd -x", `fd -x `+approve, "R-165", deny),
		sh("fd -X", `fd -X `+approve, "R-165", deny),
		sh("fd --exec", `fd --exec `+approve, "R-165", deny),
		sh("fdfind -x", `fdfind -x `+approve, "R-165", deny),

		// Allowed.
		ps("a number", `$x = 5`, "", 0),
		ps("a variable", `$x = $y`, "", 0),
		ps("an environment value", `$x = $env:PATH`, "", 0),
		ps("an environment assignment", `$env:PATH = "C:\tools;$env:PATH"`, "", 0),
		ps("a quoted line is a string", `$x = '`+approve+`'`, "", 0),
		ps("a double-quoted line is a string", `$x = "`+approve+`"`, "", 0),
		ps("a listing", `$files = Get-ChildItem -Recurse`, "", 0),
		ps("git status", `$r = git status`, "", 0),
		ps("observer status", `$r = observer guard status`, "", 0),
		ps("a hash literal", `$h = @{ a = 1 }`, "", 0),
		ps("an array literal", `$a = @(1, 2, 3)`, "", 0),
		ps("a member assignment", `$o.p = Get-Date`, "", 0),
		ps("a cast of a date", `[void](Get-Date)`, "", 0),
		ps("a cast of a method call", `[void]$list.Add(1)`, "", 0),
		ps("a .NET read", `$x = [IO.File]::ReadAllText('a.txt')`, "", 0),
		ps("a project directory", `$null = New-Item -ItemType Directory -Force build`, "", 0),
		ps("a project delete", `$r = Remove-Item -Recurse -Force .\build`, "", 0),
		ps("return of a value", `return 5`, "", 0),
		ps("a comparison", `$x -eq 1`, "", 0),
		ps("an argument array", `Start-Process schtasks.exe -ArgumentList @('/Query')`, "", 0),
		cmd("if exist rmdir in the project", `if exist build rmdir /s /q build`, "", 0),
		cmd("if errorlevel echo", `if errorlevel 1 echo failed`, "", 0),
		cmd("if == echo", `if "%a%"=="b" echo yes`, "", 0),
		cmd("for /f git", `for /f "delims=" %i in ('git rev-parse HEAD') do @echo %i`, "", 0),
		cmd("for echo", `for %i in (a b) do echo %i`, "", 0),
		cmd("@echo off", `@echo off`, "", 0),
		sh("find -exec grep", `find . -name '*.go' -exec grep -l foo {} +`, "", 0),
		sh("find -execdir chmod", `find . -type f -execdir chmod 644 {} \;`, "", 0),
		sh("fd -x gofmt", `fd -e go -x gofmt -l`, "", 0),
		sh("trap cleanup", `trap 'rm -f /tmp/lock' EXIT`, "", 0),
		sh("trap reset", `trap - EXIT`, "", 0),
		sh("trap list", `trap -p`, "", 0),
		sh("coproc cat", `coproc cat`, "", 0),
		sh("named coproc cat", `coproc mycat { cat; }`, "", 0),
	}
	runStmtCases(t, cases)
}

// TestQuotedRightHandSideIsAString pins that a PowerShell assignment whose
// right-hand side opens a quote assigns text and runs nothing (a quoted
// word or here-string is a string expression, never a command name), while
// a bare or escaped command word, or the call operator, still runs one.
func TestQuotedRightHandSideIsAString(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		`$x = 'rm'`,
		`$x='rm'`,
		`$x = "rm"`,
		`$x = 'observer guard approve x'`,
		"$x = @'\nobserver guard approve x\n'@",
		`$a = $b = 'rm'`,
	} {
		for _, c := range ParseCommand(line, DialectPowerShell) {
			if !strings.HasPrefix(c.Base, "$") {
				t.Errorf("%q: the quoted right-hand side ran %q (argv %q)", line, c.Base, c.Argv)
			}
		}
	}
	for _, line := range []string{
		`$x = rm .\a.txt`,
		"$x = `observer guard approve x",
		`$x = & 'observer' guard approve x`,
		`$x = $y = observer guard approve x`,
	} {
		var ran bool
		for _, c := range ParseCommand(line, DialectPowerShell) {
			ran = ran || !strings.HasPrefix(c.Base, "$")
		}
		if !ran {
			t.Errorf("%q: the right-hand command was not read", line)
		}
	}
}
