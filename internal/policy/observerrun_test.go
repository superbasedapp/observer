package policy

import (
	"strings"
	"testing"
)

// TestObserverRunIsALauncher pins the v1.49.2 lane GUARD finding: `observer
// run` runs the command after its own flags, so the guard reads that command
// as a unit one level deeper (observerRunLauncher) and every rule sees it.
// Help on `run`, and a command that is itself allowed, stay allowed.
func TestObserverRunIsALauncher(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// The command after run's flags is read.
		sh("run -- rm -rf home", `observer run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("run --quiet -- rm -rf home", `observer run --quiet -- rm -rf ~`, "R-101", DecisionDeny),
		sh("run with no --", `observer run rm -rf ~`, "R-101", DecisionDeny),
		sh("run --config value then the command", `observer run --config /tmp/c.toml rm -rf ~`, "R-101", DecisionDeny),
		sh("run --config= then the command", `observer run --config=/tmp/c.toml --no-filter rm -rf ~`, "R-101", DecisionDeny),
		sh("run with a root flag first", `observer --no-crossmount run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("run -- guard disable", `observer run -- observer guard disable`, "R-165", DecisionDeny),
		sh("run -- force push", `observer run -- git push --force origin main`, "R-110", DecisionDeny),
		sh("run -- curl to the approvals route", `observer run -- curl -X POST http://127.0.0.1:8820/api/guard/approvals/1/approve`, "R-165", DecisionDeny),
		sh("run nested in run", `observer run -- observer run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("run in bash -c", `bash -c 'observer run -- rm -rf ~'`, "R-101", DecisionDeny),
		// Every Observer name and package runner form reaches it.
		sh("superbased run", `superbased run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("npx run", `npx @superbased/observer run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("npm exec --package run", `npm exec --package=superbased -- superbased run -- observer guard disable`, "R-165", DecisionDeny),
		// The environment before run, and before the command it runs.
		sh("HOME before run", `HOME=/x observer run -- observer org-console members get`, "R-116", DecisionDeny),
		sh("HOME inside run", `observer run -- HOME=/x observer org-console members get`, "R-116", DecisionDeny),
		sh("HOME+= inside run", `observer run -- HOME+=/x observer org-console members get`, "R-116", DecisionDeny),
		// Past the reach's work budget every run word is read as the verb.
		sh("run past the work budget", `observer `+strings.Repeat("--no-crossmount ", maxCobraReachWork+10)+`run -- rm -rf ~`, "R-101", DecisionDeny),
		sh("benchmark run past the work budget reads its operand", `observer `+strings.Repeat("--no-crossmount ", maxCobraReachWork+10)+`benchmark run spec.toml`, "", 0),
		// A flag run does not declare: cobra refuses the line, read deny-biased.
		sh("an unknown run flag", `observer run --bogus rm -rf ~`, "R-101", DecisionDeny),
		// Negative: help, allowed commands, other verbs.
		sh("run --help", `observer run --help -- rm -rf ~`, "", 0),
		sh("run -h", `observer run -h rm -rf ~`, "", 0),
		sh("run a read", `observer run -- git log -n5`, "", 0),
		sh("run the command's own help", `observer run rm --help`, "", 0),
		sh("run go test", `observer run --quiet -- go test ./...`, "", 0),
		sh("run an assignment then a read", `observer run -- X=1 git log`, "", 0),
		sh("bare run", `observer run`, "", 0),
		sh("a verb named like run", `observer runs`, "", 0),
		sh("guard status through run", `observer run -- observer guard status`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-101", "R-110", "R-116", "R-165")
}
