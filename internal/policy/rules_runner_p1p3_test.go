package policy

import (
	"testing"
	"time"
)

// TestRunnerAliasesReachObserver pins review P1 (v1.49.2 lane GUARD round
// 3): every way a package runner or Python starts Observer's CLI is read as
// Observer's CLI, so its R-165 rows apply: npm's `x` alias, bun's `x`,
// uv's `tool run` and `run`, a bare runner's bin operand (`npx observer`,
// `pnpm exec observer`, `yarn observer`), and `python -m observer` with
// CPython's option reading.
func TestRunnerAliasesReachObserver(t *testing.T) {
	t.Parallel()
	const verb = ` guard approve x`
	runCLICases(t, []cliCase{
		{"npm x", `npm x @superbased/observer --` + verb, "R-165", DecisionDeny},
		{"npm x -y", `npm x -y @superbased/observer` + verb, "R-165", DecisionDeny},
		{"npm x --package", `npm x --package=superbased-observer -- observer` + verb, "R-165", DecisionDeny},
		{"bun x", `bun x @superbased/observer` + verb, "R-165", DecisionDeny},
		{"bun x superbased", `bun x superbased` + verb, "R-165", DecisionDeny},
		{"bun run observer", `bun run observer` + verb, "R-165", DecisionDeny},
		{"bun observer", `bun observer` + verb, "R-165", DecisionDeny},
		{"uv tool run --from", `uv tool run --from superbased-observer observer` + verb, "R-165", DecisionDeny},
		{"uv tool run", `uv tool run superbased-observer` + verb, "R-165", DecisionDeny},
		{"uv run observer", `uv run observer` + verb, "R-165", DecisionDeny},
		{"uv run --with", `uv run --with superbased-observer observer` + verb, "R-165", DecisionDeny},
		{"npx observer (the project's bin)", `npx observer` + verb, "R-165", DecisionDeny},
		{"pnpm exec observer", `pnpm exec observer` + verb, "R-165", DecisionDeny},
		{"pnpm observer", `pnpm observer` + verb, "R-165", DecisionDeny},
		{"yarn observer", `yarn observer` + verb, "R-165", DecisionDeny},
		{"yarn exec superbased", `yarn exec superbased` + verb, "R-165", DecisionDeny},
		{"python -m observer", `python -m observer` + verb, "R-165", DecisionDeny},
		{"python3 -m observer", `python3 -m observer` + verb, "R-165", DecisionDeny},
		{"python3.12 -I -m", `python3.12 -I -m observer` + verb, "R-165", DecisionDeny},
		{"python3 -Imobserver", `python3 -Imobserver` + verb, "R-165", DecisionDeny},
		{"python -X dev -m", `python -X dev -m observer` + verb, "R-165", DecisionDeny},
		{"python -W ignore -m observer.__main__", `python -W ignore -m observer.__main__` + verb, "R-165", DecisionDeny},
		{"py -3.12 -m", `py -3.12 -m observer` + verb, "R-165", DecisionDeny},
		{"py -V:3.12 -m", `py -V:3.12 -m observer` + verb, "R-165", DecisionDeny},
		{"a launch through python -m", `python3 -m observer launch claude`, "R-168", DecisionAsk},
		// Round 4 (review R3-S4): a package flag naming another package
		// leaves the command Observer's (the runner finds it on PATH), and
		// the other runner forms.
		{"npx -p another package", `npx -p cowsay observer` + verb, "R-165", DecisionDeny},
		{"npx --package another package", `npx --package cowsay observer` + verb, "R-165", DecisionDeny},
		{"npm exec --package= --", `npm exec --package=cowsay -- observer` + verb, "R-165", DecisionDeny},
		{"pnpm dlx --package=", `pnpm dlx --package=cowsay observer` + verb, "R-165", DecisionDeny},
		{"uvx --from another package", `uvx --from cowsay observer` + verb, "R-165", DecisionDeny},
		{"pipx run --spec another package", `pipx run --spec cowsay superbased` + verb, "R-165", DecisionDeny},
		{"yarn run observer", `yarn run observer` + verb, "R-165", DecisionDeny},
		{"uv run python -m observer", `uv run python -m observer` + verb, "R-165", DecisionDeny},
		{"uv run python3 -I -m observer", `uv run --with x python3 -I -m observer` + verb, "R-165", DecisionDeny},
		{"uv run -m observer", `uv run -m observer` + verb, "R-165", DecisionDeny},
		{"poetry run observer", `poetry run observer` + verb, "R-165", DecisionDeny},
		{"poetry run python -m observer", `poetry run python -m observer` + verb, "R-165", DecisionDeny},
		{"pdm run superbased", `pdm run superbased` + verb, "R-165", DecisionDeny},
		{"hatch run observer", `hatch run observer` + verb, "R-165", DecisionDeny},
		// Other programs stay out.
		{"python -m pip", `python -m pip install requests`, "", 0},
		{"python -m another module", `python3 -m observerx` + verb, "", 0},
		{"python runs a script", `python3 script.py -m observer` + verb, "", 0},
		{"python -c", `python3 -c 'print(1)' -m observer` + verb, "", 0},
		{"npm x another package", `npm x cowsay` + verb, "", 0},
		{"uv run python another module", `uv run python -m pytest -k approve`, "", 0},
		{"uv run python a script", `uv run python script.py` + verb, "", 0},
		{"yarn run a script", `yarn run build`, "", 0},
		{"poetry run pytest", `poetry run pytest -k approve`, "", 0},
		{"npx -p another package, its command", `npx -p cowsay cowsay hello`, "", 0},
		{"uv run another command", `uv run pytest -k approve`, "", 0},
		{"bun run a script", `bun run build`, "", 0},
		{"yarn add", `yarn add superbased-observer`, "", 0},
		{"pnpm install", `pnpm install`, "", 0},
	})
}

// TestExpandedVerbIsAnyVerb pins review P3 (v1.49.2 lane GUARD round 3,
// deny-biased): a word the shell expands at a subcommand position (a
// variable, ${IFS}, a command substitution, a glob, a brace list) may be any
// subcommand, so every row whose path it may complete matches; and a
// program word the shell expands may be Observer's CLI. An expansion where
// no subcommand is read (an operand) changes nothing. In enforce mode the
// strictest reading is a deny; in observe mode a row's ask outranks a deny's
// flag, so there any R-165 or R-168 stop is the reading.
func TestExpandedVerbIsAnyVerb(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, line string
		stop       bool
	}{
		{"$V at the verb", `observer cloud $V --yes`, true},
		{"V assigned first", `V=delete-account; observer cloud $V --yes`, true},
		{"${IFS} joins the flag", `observer cloud delete-account${IFS}--yes`, true},
		{"\"$O\" as the program", `"$O" cloud delete-account --yes`, true},
		{"O assigned first", `O=observer; "$O" cloud delete-account --yes`, true},
		{"${O} as the program", `${O} guard approve x`, true},
		{"a substitution as the program", `$(which observer) guard approve x`, true},
		{"backticks as the program", "`which observer` guard approve x", true},
		{"a glob at the verb", `observer cloud delete-accoun? --yes`, true},
		{"a brace list at the verb", `observer cloud {delete-account,} --yes`, true},
		{"a substitution at the verb", `observer cloud $(echo delete-account) --yes`, true},
		{"a quoted substitution at the verb", `observer cloud "$(printf delete-account)" --yes`, true},
		{"the group expanded", `observer $G approve x`, true},
		{"the whole verb expanded", `observer $CMD`, true},
		{"through npx", `npx -y @superbased/observer cloud $V --yes`, true},
		// An expansion in an operand, or a program that is not Observer's.
		{"an operand", `observer session show $ID`, false},
		{"a flag value", `observer session list --since $T`, false},
		{"another program", `$EDITOR notes.txt`, false},
		{"a substitution naming another program", `$(which git) status`, false},
		{"echo", `echo $HOME`, false},
		{"a literal verb", `observer cloud status`, false},
		// Round 4 (review R3-S2): an expanded program is read as Observer's
		// CLI only when a literal argument is a word of an Observer command
		// path; the review's lines that run something else pass.
		{"\"$O\" \"$V\" approve x", `"$O" "$V" approve x`, true},
		{"\"$O\" guard \"$V\" x", `"$O" guard "$V" x`, true},
		{"$EDITOR \"$f\"", `$EDITOR "$f"`, false},
		{"a venv python", `"$VENV/bin/python" "$SCRIPT"`, false},
		{"$PYTHON -m pytest", `$PYTHON -m pytest "$T"`, false},
		{"$NODE $ENTRY", `"$NODE" "$ENTRY"`, false},
		{"$CC $CFLAGS", `$CC $CFLAGS -o x x.c`, false},
		{"java with $JAVA_OPTS", `"$JAVA_HOME/bin/java" $JAVA_OPTS -jar app.jar`, false},
		{"sudo \"$0\" \"$@\"", `sudo "$0" "$@"`, false},
		{"a node_modules tool", `./node_modules/.bin/$TOOL "$ARG"`, false},
		{"exec a wrapper's target", `exec "$HOME/.local/bin/junie" "$@"`, false},
		{"a substitution naming python", `$(which python) -m pytest "$T"`, false},
		// Ledger V1492-GUARD-20: no literal word at all.
		{"\"$O\" \"$V\" (ledgered)", `"$O" "$V"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const root = "/home/u/proj"
			ev := Event{
				Kind: KindShellExec, Target: tc.line,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
			}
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
				case tc.stop && mode == ModeEnforce && (!ours || v.Decision != DecisionDeny):
					t.Errorf("%s: want an R-165/R-168 deny, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				case tc.stop && mode == ModeObserve && !ours:
					t.Errorf("%s: want an R-165/R-168 stop, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				}
			}
		})
	}
}

// TestExpandedProgramLaunchVerbAndCmd pins R3-S2's two other shapes: a
// launcher verb the configuration declares, after an expanded program,
// still asks (R-168); cmd.exe's `"%PYTHON%" "%SCRIPT%"` passes.
func TestExpandedProgramLaunchVerbAndCmd(t *testing.T) {
	t.Parallel()
	runCLICases(t, []cliCase{
		{"\"$O\" claude", `"$O" claude`, "R-168", DecisionAsk},
		{"$(which observer) codex", `$(which observer) codex`, "R-168", DecisionAsk},
		{"\"$O\" with no launcher verb", `"$O" --version`, "", 0},
	})
	for _, mode := range []Mode{ModeObserve, ModeEnforce} {
		e, err := New(Config{Mode: mode, Home: `C:\Users\u`, LaunchVerbs: testLaunchVerbs})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{`"%PYTHON%" "%SCRIPT%"`, `%NODE% %ENTRY%`} {
			v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Dialect: DialectCmd, Cwd: `C:\Users\u\p`, ProjectRoot: `C:\Users\u\p`, SessionID: "s1"})
			if v.RuleID == "R-165" || v.RuleID == "R-168" {
				t.Errorf("%s %s: want it to pass, got %s %s (%q)", mode, line, v.RuleID, v.Decision, v.Reason)
			}
		}
		v := e.Evaluate(Event{Kind: KindShellExec, Target: `"%O%" guard approve x`, Dialect: DialectCmd, Cwd: `C:\Users\u\p`, ProjectRoot: `C:\Users\u\p`, SessionID: "s1"})
		if v.RuleID != "R-165" {
			t.Errorf("%s: want %%O%% guard approve stopped, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
		}
	}
}
