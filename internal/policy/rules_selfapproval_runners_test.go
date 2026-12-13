package policy

import "testing"

// TestObserverRunnerForms pins fork review GRD-S4 (v1.49.2 lane GUARD): every
// Observer package installs both the `observer` and the `superbased` command,
// the unscoped npm package `superbased` is an Observer package, and a package
// runner may name the package with a flag and run one of its commands as the
// operand. Each form reaches the same CLI rows as the `observer` binary;
// another package's command never does.
func TestObserverRunnerForms(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// The superbased binary.
		sh("superbased guard approve", `superbased guard approve x`, "R-165", DecisionDeny),
		sh("superbased by path", `/usr/local/bin/superbased guard disable`, "R-165", DecisionDeny),
		sh("superbased.exe", `superbased.exe guard approve x`, "R-165", DecisionDeny),
		sh("superbased in bash -c", `bash -c 'superbased guard disable'`, "R-165", DecisionDeny),
		sh("superbased config set guard", `superbased config set guard.mode observe`, "R-165", DecisionDeny),
		// The unscoped short-name npm package.
		sh("npx superbased api put", `npx superbased api put /api/guard/policy --data '{}'`, "R-165", DecisionDeny),
		sh("npx superbased versioned", `npx -y superbased@3.49.1 guard approve x`, "R-165", DecisionDeny),
		sh("npx superbased then the superbased command", `npx superbased superbased guard disable`, "R-165", DecisionDeny),
		// A package flag naming the package, the command as the operand.
		sh("npm exec --package= then observer", `npm exec --package=@superbased/observer -- observer guard approve x`, "R-165", DecisionDeny),
		sh("npm exec --package then superbased", `npm exec --package @superbased/observer -- superbased guard approve x`, "R-165", DecisionDeny),
		sh("npx -p superbased", `npx -p superbased superbased guard disable`, "R-165", DecisionDeny),
		sh("npx --package= the PyPI name", `npx --package=superbased-observer observer guard disable`, "R-165", DecisionDeny),
		sh("pnpm dlx --package", `pnpm dlx --package=@superbased/observer observer guard approve x`, "R-165", DecisionDeny),
		sh("yarn dlx -p", `yarn dlx -p @superbased/observer observer guard approve x`, "R-165", DecisionDeny),
		sh("uvx --from", `uvx --from superbased-observer superbased guard approve x`, "R-165", DecisionDeny),
		sh("uvx --from with a version", `uvx --from 'superbased-observer==1.49.1' observer guard disable`, "R-165", DecisionDeny),
		sh("pipx run --spec", `pipx run --spec superbased-observer observer guard approve x`, "R-165", DecisionDeny),
		// A package flag naming another package still runs `observer` from
		// PATH when that package has none (round 4, review R3-S4).
		sh("uvx --from another package, then observer", `uvx --from cowsay observer guard approve x`, "R-165", DecisionDeny),
		// A runner flag the table does not know takes the next word (deny-biased).
		sh("npx --cache dir then the package", `npx --cache /tmp/c @superbased/observer guard approve x`, "R-165", DecisionDeny),
		// The same forms reach R-116 and R-168.
		sh("superbased org-console with HOME", `HOME=/x superbased org-console members get`, "R-116", DecisionDeny),
		sh("npm exec --package org-console with a proxy", `HTTPS_PROXY=http://127.0.0.1:9 npm exec --package=superbased -- superbased org-console members get`, "R-116", DecisionDeny),
		// Negative: reads, and other packages' commands.
		sh("superbased guard status is a read", `superbased guard status`, "", 0),
		sh("superbased org-console read", `superbased org-console members get`, "", 0),
		sh("another package through --package", `npm exec --package=cowsay -- cowsay guard approve`, "", 0),
		sh("another command from the Observer package", `npm exec --package=@superbased/observer -- cowsay guard approve`, "", 0),
		sh("npx another package", `npx cowsay guard approve`, "", 0),
		sh("npx a package named like a flag value", `npx -y cowsay superbased guard approve`, "", 0),
		sh("a package whose name starts with superbased", `npx superbased-tools guard approve x`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165", "R-116", "R-168")

	// R-168 asks in both modes.
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{`superbased launch claude`, `npm exec --package=superbased -- superbased launch claude`} {
		v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		if v.RuleID != "R-168" || v.Decision != DecisionAsk {
			t.Errorf("%s: got %s/%s, want R-168/ask", line, v.RuleID, v.Decision)
		}
	}
}
