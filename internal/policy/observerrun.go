package policy

import "strings"

// `observer run` (cmd/observer run.go) runs the command after its own flags:
// the hook's shell rewrite turns an agent's `git log` into `observer run --
// git log` so its output passes the shell filter. The guard judges the line
// the agent wrote, before that rewrite, so a line the agent writes with
// `observer run` in front was the agent's own way to run any command: the
// unit's Base was `observer`, no row of the CLI tables names `run`, and
// `observer run -- rm -rf ~`, `observer run -- observer guard disable` and
// `observer run -- git push --force` were allowed (found by lane GUARD,
// v1.49.2, while working NODE-F12 follow-up 5).
//
// `observer run` is a launcher here, a row resolved in launcherFor like
// `wsl --` or `docker exec`: every way cobra reads the line to `run`
// (cobraReadings) gives the argv run.go executes, and each is parsed as a
// first-class unit one level deeper, so every rule sees the command (its
// leading NAME=value and NAME+=value words are its environment, as run.go
// now applies them the way a shell does). The binary's other names and the
// package runner forms reach it through observerArgs.

// observerRunPath is the cobra path of `observer run`.
var observerRunPath = []string{"run"}

// observerRunFlags are `observer run`'s own flags beyond observerValueFlags
// (its --config) and observerRootFlags. Its flag set stops at its first
// operand (SetInterspersed(false)): that word and every word after it are
// the command it runs. cmd/observer TestObserverRunGuardReadsCobra pins
// them to the cobra command.
var observerRunFlags = cliFlags{boolean: setOf("--json-stats", "--no-filter", "--quiet"), stopsAtOperand: true}

// observerRunWrapperName is the wrapper name a unit run by `observer run`
// carries on Command.Wrappers (launcherWrapperNames includes it).
const observerRunWrapperName = "observer run"

// observerRunLauncher returns the launcher row for a unit that is an
// Observer CLI invocation reaching `run` (any binary name or package runner
// form observerArgs reads), resolved in the unit's dialect.
func observerRunLauncher(cmd *Command) (launcherSpec, bool) {
	args, ok := observerArgs(cmd)
	if !ok || !cobraReachesPath(args, observerRunPath) {
		return launcherSpec{}, false
	}
	dialect := cmd.Dialect
	return launcherSpec{
		name:    observerRunWrapperName,
		resolve: func(argv []string) launchResult { return observerRunCandidates(argv, dialect) },
	}, true
}

// observerRunCandidates returns every argv `observer run` could execute for
// the invocation argv: one per way cobra reads the line to `run` that does
// not ask for help, the operands its flag parser leaves. A way the parser
// refuses (a flag run does not declare: cobra would refuse the line and run
// nothing) is read deny-biased all the same: its flags are skipped (a flag
// written without "=" that observerValueFlags lists takes the next word) up
// to the first operand or "--". named is set when any way runs something,
// or the line reaches `run` in more ways than cobraReadings returns; then
// every `run` word is also read as the verb (deny-biased), so a line past
// the reach's work budget still has its commands read.
func observerRunCandidates(argv []string, dialect Dialect) launchResult {
	cmd := &Command{Base: canonicalBase(argv[0], dialect), Argv: argv, Dialect: dialect}
	args, ok := observerArgs(cmd)
	if !ok {
		return launchResult{}
	}
	rests, complete := cobraReadings(args, observerRunPath)
	res := launchResult{named: !complete}
	if !complete {
		// More ways than cobraReadings returns (or past its work budget):
		// also read every `run` word as the verb, deny-biased.
		for i, a := range args {
			if a == observerRunPath[0] {
				if ops := observerRunOperandsLoose(args[i+1:]); len(ops) > 0 {
					res.candidates = append(res.candidates, ops)
				}
			}
		}
	}
	for _, rest := range rests {
		help, ops, parsed := pflagRead(rest, observerRunFlags, "--help", "h")
		switch {
		case parsed && help:
			continue // prints run's help, runs nothing
		case !parsed:
			ops = observerRunOperandsLoose(rest)
		}
		if len(ops) > 0 {
			res.named = true
			res.candidates = append(res.candidates, ops)
		}
	}
	return res
}

// observerRunOperandsLoose reads rest deny-biased: flags skipped up to the
// first operand, or past "--"; a flag observerValueFlags lists, written
// without "=", takes the next word.
func observerRunOperandsLoose(rest []string) []string {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--":
			return rest[i+1:]
		case len(a) < 2 || a[0] != '-':
			return rest[i:]
		case !strings.Contains(a, "=") && observerValueFlags[a]:
			i++
		}
	}
	return nil
}
