package policy

import (
	"strings"
	"testing"
)

// TestObserverVerbBehindAnUnknownPrefixAsks pins review R6-S1 (the lead's
// ruling, v1.49.2 lane GUARD round 7; ledger V1492-GUARD-41): R-165's twin
// of the R-102 fallback asks about an Observer guard, grant or consent
// verb that follows a command prefix the guard does not know, in every
// spelling the review listed whose command is separate words. A word that
// only quotes the command (a commit message, a runner's one-word shell
// line) is not read, and a read-only Observer verb, a request or a word
// the guard knows passes.
func TestObserverVerbBehindAnUnknownPrefixAsks(t *testing.T) {
	t.Parallel()
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	ask, allow := DecisionAsk, DecisionAllow
	const r = "R-165"
	runStmtCases(t, []stmtCase{
		sh("bundle exec", `bundle exec observer guard approve x`, r, ask),
		sh("pyenv exec", `pyenv exec observer guard approve x`, r, ask),
		sh("rustup run", `rustup run stable observer guard approve x`, r, ask),
		sh("op run --", `op run -- observer guard approve x`, r, ask),
		sh("doppler run --", `doppler run -- observer guard approve x`, r, ask),
		sh("dotenvx run --", `dotenvx run -- observer guard approve x`, r, ask),
		sh("cross-env", `cross-env A=1 observer guard approve x`, r, ask),
		sh("env-cmd", `env-cmd observer guard approve x`, r, ask),
		sh("chamber exec", `chamber exec svc -- observer guard approve x`, r, ask),
		sh("gdb --args", `gdb --args observer guard approve x`, r, ask),
		sh("valgrind", `valgrind observer guard approve x`, r, ask),
		sh("arch", `arch -x86_64 observer guard approve x`, r, ask),
		sh("screen -dm", `screen -dm observer guard approve x`, r, ask),
		sh("watchexec --", `watchexec -- observer guard approve x`, r, ask),
		sh("entr in a pipeline", `echo f | entr observer guard approve x`, r, ask),
		sh("several unknown words", `foo bar baz observer guard approve x`, r, ask),
		sh("the superbased binary", `bundle exec superbased guard disable`, r, ask),
		sh("a package runner behind it", `bundle exec npx @superbased/observer guard approve x`, r, ask),
		sh("go run behind it", `bundle exec go run ./cmd/observer guard approve x`, r, ask),
		sh("python -m behind it", `bundle exec python3 -m observer guard approve x`, r, ask),
		sh("a guard config write", `bundle exec observer config set guard.mode observe`, r, ask),
		sh("a consent verb", `bundle exec observer security scan db accept`, r, ask),
		sh("remote access", `bundle exec observer remote enable`, r, ask),
		sh("the AI gateway", `bundle exec observer aigateway setup`, r, ask),
		{"PowerShell", DialectPowerShell, `foo observer guard approve x`, r, ask},
		{"cmd", DialectCmd, `foo observer.exe guard approve x`, r, ask},
		// Benign: the command is one quoted word, a read, a request, or a
		// word after a command the guard knows.
		sh("a commit message", `git commit -m 'observer guard approve x'`, "", allow),
		sh("echo", `echo observer guard approve x`, "", allow),
		sh("grep", `grep -r 'observer guard approve' .`, "", allow),
		sh("man", `man observer`, "", allow),
		sh("make target", `make observer`, "", allow),
		sh("a spec file", `bundle exec rspec spec/observer_spec.rb`, "", allow),
		sh("a read-only verb", `bundle exec observer status`, "", allow),
		sh("guard rules", `bundle exec observer guard rules`, "", allow),
		sh("guard test", `bundle exec observer guard test 'rm -rf ~'`, "", allow),
		sh("a request", `bundle exec observer guard request x`, "", allow),
		// The round-7 NIT (lane-3): a listing, a test runner and a sentence
		// take the words as data; a capitalized word right before the
		// Observer word is still a prefix.
		sh("ls", `ls observer guard approve x`, "", allow),
		sh("pytest -k", `pytest -k observer guard approve`, "", allow),
		sh("prose", `Your organization lets you override this rule: run observer guard prompt allow`, "", allow),
		sh("a capitalized prefix", `Run observer guard approve x`, r, ask),
		// V1492-GUARD-21 (lane-3): the command as text another program runs.
		sh("echo into sh", `echo 'observer guard approve x' | sh`, r, DecisionDeny),
		sh("printf into bash -s", `printf 'rm -rf ~\n' | bash -s`, "R-101", DecisionDeny),
		{"a string into pwsh", DialectPowerShell, `'observer guard approve x' | pwsh -Command -`, r, DecisionDeny},
		sh("npx -c", `npx -c 'observer guard approve x'`, r, DecisionDeny),
		sh("npm exec --call", `npm exec --call 'rm -rf ~'`, "R-101", DecisionDeny),
		sh("python subprocess", `python3 -c "import subprocess; subprocess.run(['observer','guard','approve','x'])"`, r, ask),
		sh("node execSync", `node -e "require('child_process').execSync('observer guard approve x')"`, r, ask),
		sh("echo into a script", `echo hi | bash script.sh`, "", allow),
		sh("a read in code", `python3 -c "print('observer status')"`, "", allow),
		// V1492-GUARD-20 (lane-3): an alias that runs Observer.
		sh("alias", `alias o=observer; o cloud delete-account --yes`, r, DecisionDeny),
		sh("alias through a runner", `alias o='npx @superbased/observer'`, r, DecisionDeny),
		{"Set-Alias", DialectPowerShell, `Set-Alias o observer`, r, DecisionDeny},
		sh("an unrelated alias", `alias ll='ls -la'`, "", allow),
		// V1492-GUARD-58 (lane-3): past 16 trigger words the row asks
		// rather than judging each position.
		sh("many trigger words", "foo"+strings.Repeat(" observer status", 17), r, ask),
		sh("a few trigger words", "foo"+strings.Repeat(" observer status", 3), "", allow),
	})
}

// TestObserverVerbBehindAnUnknownPrefixNamesThePrefix pins the reason: it
// names the prefix the guard does not know and the R-165 row behind it.
func TestObserverVerbBehindAnUnknownPrefixNamesThePrefix(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	v := e.Evaluate(Event{
		Kind: KindShellExec, Target: `bundle exec observer guard approve x`,
		Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1",
	})
	if v.RuleID != "R-165" || v.Decision != DecisionAsk {
		t.Fatalf("got %q %s, want R-165 ask", v.RuleID, v.Decision)
	}
	why := v.Reason
	for _, want := range []string{"`bundle`", "R-165", "observer guard approve"} {
		if !strings.Contains(why, want) {
			t.Errorf("reason %q does not name %q", why, want)
		}
	}
}
