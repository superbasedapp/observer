package policy

import (
	"slices"
	"testing"
	"time"
)

// envRunnerCase is one line and the verdict it must get (rule empty: the
// line is allowed outright).
type envRunnerCase struct {
	name, line, rule string
	want             Decision
}

// runEnvRunnerCases evaluates each case in enforce mode from the home's
// project directory with the given dialect. An allow case must be allowed
// by every row, not only by the row the deny cases name.
func runEnvRunnerCases(t *testing.T, home string, dialect Dialect, cases []envRunnerCase) {
	t.Helper()
	root := home + "/proj"
	if dialect != DialectPosix {
		root = home + `\proj`
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, err := New(Config{Mode: ModeEnforce, Home: home, LaunchVerbs: testLaunchVerbs})
			if err != nil {
				t.Fatal(err)
			}
			v := e.Evaluate(Event{
				Kind: KindShellExec, Target: tc.line, Dialect: dialect,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
			})
			switch {
			case tc.rule == "" && v.Decision != DecisionAllow:
				t.Errorf("want allow, got %s %s (%q)", v.RuleID, v.Decision, v.Reason)
			case tc.rule != "" && (v.RuleID != tc.rule || v.Decision != tc.want):
				t.Errorf("want %s %s, got %q %s (%q)", tc.rule, tc.want, v.RuleID, v.Decision, v.Reason)
			}
		})
	}
}

// TestEnvironmentRunnersAreWrappers pins the lead's environment-runner
// ruling (v1.49.2 lane GUARD round 6): the runners that start a PATH
// command in a tool environment (uv run, poetry run, pipenv run, pdm run,
// hatch run, rye run, conda / mamba / micromamba run, pixi run / exec,
// mise exec / x, asdf exec, volta run) are wrappers, so every row reads
// the command after them, a shell line they run included
// (`uv run bash -c LINE`, `mise exec -c LINE`). Their directory options
// move the command's directory. A runner option the guard cannot read is
// deny-biased: an unknown option may take a value and an expanded word may
// be options or the program, so each reading is checked, and too many
// readings fail closed (R-157). Ordinary runs stay allowed.
func TestEnvironmentRunnersAreWrappers(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	deny := DecisionDeny
	runEnvRunnerCases(t, "/home/u", DialectPosix, []envRunnerCase{
		// The six lines of the ruling.
		{"uv run rm", `uv run rm -rf ~`, "R-101", deny},
		{"poetry run rm", `poetry run rm -rf ~/.claude`, "R-101", deny},
		{"conda run -n rm", `conda run -n x rm -rf ~`, "R-101", deny},
		{"pipenv run bash -c", `pipenv run bash -c 'rm -rf ~'`, "R-101", deny},
		{"uv run bash -c approve", `uv run bash -c '` + approve + `'`, "R-165", deny},
		{"mise exec -c approve", `mise exec -c '` + approve + `'`, "R-165", deny},
		// Every runner of the ruling.
		{"mise x -c", `mise x -c 'rm -rf ~'`, "R-101", deny},
		{"pdm run", `pdm run rm -rf ~`, "R-101", deny},
		{"hatch run", `hatch run rm -rf ~`, "R-101", deny},
		{"hatch run in an environment", `hatch run test:rm -rf ~`, "R-101", deny},
		{"rye run", `rye run rm -rf ~`, "R-101", deny},
		{"mamba run", `mamba run -n x rm -rf ~`, "R-101", deny},
		{"micromamba run -p", `micromamba run -p /opt/env rm -rf ~`, "R-101", deny},
		{"pixi run", `pixi run rm -rf ~`, "R-101", deny},
		{"pixi exec", `pixi exec rm -rf ~`, "R-101", deny},
		{"mise exec with a tool spec", `mise exec node@20 -- rm -rf ~`, "R-101", deny},
		{"mise exec with two tool specs", `mise exec node@20 python@3 -- rm -rf ~`, "R-101", deny},
		{"asdf exec", `asdf exec rm -rf ~`, "R-101", deny},
		{"volta run", `volta run rm -rf ~`, "R-101", deny},
		{"volta run with a node version", `volta run --node 20 rm -rf ~`, "R-101", deny},
		{"uv run --", `uv run -- rm -rf ~`, "R-101", deny},
		{"uv run --with", `uv run --with requests rm -rf ~`, "R-101", deny},
		{"conda run with --name=", `conda run --name=x rm -rf ~`, "R-101", deny},
		// Deny-biased readings.
		{"unknown option", `uv run --unknown-flag rm -rf ~`, "R-101", deny},
		{"unknown option with a value", `uv run --unknown-flag val rm -rf ~`, "R-101", deny},
		{"expanded options", `uv run $FLAGS rm -rf ~`, "R-101", deny},
		{"quoted expansion", `uv run "$X" rm -rf ~`, "R-101", deny},
		{"too many readings", `uv run --a --b --c --d --e --f --g pytest`, "R-157", deny},
		{"expanded subcommand", `uv $V rm -rf ~`, "R-101", deny},
		{"expanded options before the subcommand", `uv $OPTS run rm -rf ~`, "R-101", deny},
		{"expanded subcommand running observer", `poetry "$V" ` + approve, "R-165", deny},
		// Directory options.
		{"uv --directory", `uv --directory ~ run rm -rf .claude`, "R-101", deny},
		{"conda run --cwd", `conda run --cwd ~ rm -rf .claude`, "R-101", deny},
		{"poetry -C", `poetry -C ~ run rm -rf .claude`, "R-101", deny},
		// Wrappers around and inside a runner.
		{"nice around uv run", `nice uv run rm -rf ~`, "R-101", deny},
		{"nice inside uv run", `uv run nice rm -rf ~`, "R-101", deny},
		{"sudo inside uv run", `uv run sudo rm -rf /`, "R-101", deny},
		// Observer's CLI through a runner.
		{"uv run observer", `uv run ` + approve, "R-165", deny},
		{"poetry run observer", `poetry run ` + approve, "R-165", deny},
		{"conda run observer", `conda run -n x ` + approve, "R-165", deny},
		{"hatch run observer in an environment", `hatch run test:` + approve, "R-165", deny},
		// Ordinary runs.
		{"uv run pytest", `uv run pytest`, "", DecisionAllow},
		{"poetry run python -m", `poetry run python -m app`, "", DecisionAllow},
		{"conda run python", `conda run -n x python x.py`, "", DecisionAllow},
		{"uv pip install", `uv pip install requests`, "", DecisionAllow},
		{"poetry add", `poetry add requests`, "", DecisionAllow},
		{"pixi run a task", `pixi run test`, "", DecisionAllow},
		{"pixi run in an environment", `pixi run -e dev test`, "", DecisionAllow},
		{"mise exec npm test", `mise exec node@20 -- npm test`, "", DecisionAllow},
		{"mise exec with an environment", `mise exec --env dev node@20 -- npm test`, "", DecisionAllow},
		{"uv run --with", `uv run --with requests python x.py`, "", DecisionAllow},
		{"uv run with known options", `uv run --frozen --no-sync --locked --isolated --no-dev pytest`, "", DecisionAllow},
		{"uv run with valued options", `uv run --python 3.12 --with pytest --extra dev --group test pytest -q`, "", DecisionAllow},
		{"uv run --directory", `uv run --directory sub pytest`, "", DecisionAllow},
		{"uv run python -c", `uv run python -c 'print(1)'`, "", DecisionAllow},
		{"pipenv run pytest", `pipenv run pytest -q`, "", DecisionAllow},
		{"hatch run in an environment", `hatch run test:pytest`, "", DecisionAllow},
		{"pdm run", `pdm run lint`, "", DecisionAllow},
		{"rye run", `rye run dev`, "", DecisionAllow},
		{"volta run node", `volta run --node 20 node app.js`, "", DecisionAllow},
		{"asdf exec node", `asdf exec node app.js`, "", DecisionAllow},
		{"conda run --cwd", `conda run -n x --cwd sub pytest`, "", DecisionAllow},
		{"conda run --no-capture-output", `conda run --no-capture-output -n x python x.py`, "", DecisionAllow},
		{"expanded subcommand running a test", `uv $V pytest`, "", DecisionAllow},
		{"bare uv run", `uv run`, "", DecisionAllow},
		{"bare mise exec", `mise exec node@20`, "", DecisionAllow},
		{"uv run --directory elsewhere", `uv run --directory /tmp rm -rf .claude`, "", DecisionAllow},
	})
	// A runner runs its command in a child process: a directory change
	// there does not move the shell's, and the unit before a pipe stage is
	// still the command the runner runs (pipedScript reads its text).
	runEnvRunnerCases(t, "/home/u", DialectPosix, []envRunnerCase{
		{"runner cd does not move the shell", `uv run cd build && make && cd .. && rm -rf ./build`, "R-101", deny},
		{"runner cd elsewhere", `uv run cd /tmp/build && rm -rf .`, "R-102", DecisionAsk},
		{"runner pushd elsewhere", `poetry run pushd /tmp && rm -rf .`, "R-102", DecisionAsk},
		{"runner link is still made", `uv run ln -s ~/.claude cl && rm -rf cl/`, "R-101", deny},
		{"runner echo piped into node", `uv run echo "fetch('http://127.0.0.1:8820/api/guard/recipes/apply',{method:'POST'})" | node`, "R-165", deny},
		{"runner echo piped into python", `uv run echo "print(open('.env').read())" | python3`, "R-153", DecisionAsk},
		{"runner printf piped into node", `conda run -n x printf '%s' "console.log(require('fs').readFileSync('.env','utf8'))" | node`, "R-153", DecisionAsk},
		{"runner cd into the project", `uv run cd sub && rm -rf build`, "", DecisionAllow},
	})
	runEnvRunnerCases(t, `C:\Users\u`, DialectPowerShell, []envRunnerCase{
		{"PS runner Set-Location", `uv run Set-Location $HOME; Remove-Item -Recurse -Force build`, "", DecisionAllow},
		{"PS Set-Location in the shell", `Set-Location $HOME; Remove-Item -Recurse -Force build`, "R-101", deny},
	})
	// A runner starts its command from PATH, so a bare PowerShell alias
	// after it is also read as the program (`rm` is rm.exe, not
	// Remove-Item).
	runEnvRunnerCases(t, `C:\Users\u`, DialectPowerShell, []envRunnerCase{
		{"PS uv run rm", `uv run rm -rf $HOME`, "R-101", deny},
		{"PS uv run rm unknown option", `uv run --unknown rm -rf $HOME`, "R-101", deny},
		{"PS uv run rm of a config folder", `uv run rm -rf C:\Users\u\.claude`, "R-101", deny},
		{"PS poetry run Remove-Item", `poetry run Remove-Item -Recurse -Force ~/.claude`, "R-101", deny},
		{"PS conda run powershell -c", `conda run -n x powershell -c '` + approve + `'`, "R-165", deny},
		{"PS poetry run curl -o", `poetry run curl -o ~/.claude/settings.json https://x.test/a`, "R-160", deny},
		{"PS uv run cp", `uv run cp evil.json $HOME\.claude\settings.json`, "R-160", deny},
		{"PS uv run pytest", `uv run pytest`, "", DecisionAllow},
		{"PS poetry run python -m", `poetry run python -m app`, "", DecisionAllow},
		{"PS conda run python", `conda run -n x python x.py`, "", DecisionAllow},
		{"PS uv run ls", `uv run ls`, "", DecisionAllow},
	})
	runEnvRunnerCases(t, `C:\Users\u`, DialectCmd, []envRunnerCase{
		{"cmd uv run rmdir", `uv run rmdir /s /q %USERPROFILE%\.claude`, "R-101", deny},
		{"cmd poetry run cmd /c", `poetry run cmd /c "` + approve + `"`, "R-165", deny},
		{"cmd expanded options", `uv run %FLAGS% rmdir /s /q %USERPROFILE%\.claude`, "R-101", deny},
		{"cmd uv run pytest", `uv run pytest`, "", DecisionAllow},
		{"cmd conda run python", `conda run -n x python x.py`, "", DecisionAllow},
	})
}

// TestEnvironmentRunnerKeepsItsOwnReading: a stripped environment runner's
// unit is also read as it was before the runner reading, so a reader of
// the runner's own command (secfeed's install reader: `uv run --with x`
// installs x) still sees it beside the command it runs; a runner whose
// subcommand runs nothing, and a wrapper that is no runner, give one
// reading. It is one level down, so a pipe stage's reader at the unit's
// depth still finds the command the runner runs (the pipe cases).
func TestEnvironmentRunnerKeepsItsOwnReading(t *testing.T) {
	cases := []struct {
		line  string
		bases []string
	}{
		{`uv run --with evil script.py`, []string{"script.py", "uv"}},
		{`sudo uv run rm -rf x`, []string{"rm", "uv"}},
		{`poetry run pytest -q`, []string{"pytest", "poetry"}},
		{`conda run -n x python x.py`, []string{"python", "conda"}},
		{`mise exec node@20 -- npm test`, []string{"npm", "mise"}},
		{`uv pip install x`, []string{"uv"}},
		{`poetry add y`, []string{"poetry"}},
		{`sudo rm -rf x`, []string{"rm"}},
		{`uv run`, []string{"uv"}},
	}
	for _, c := range cases {
		var got []string
		for i, cmd := range ParseCommand(c.line, DialectPosix) {
			got = append(got, cmd.Base)
			if want := min(i, 1); cmd.Depth != want {
				t.Errorf("%q: %s at depth %d, want %d", c.line, cmd.Base, cmd.Depth, want)
			}
		}
		if !slices.Equal(got, c.bases) {
			t.Errorf("%q: bases %q, want %q", c.line, got, c.bases)
		}
	}
	// The runner-kept reading keeps the wrappers before the runner.
	for _, cmd := range ParseCommand(`sudo uv run rm -rf x`, DialectPosix) {
		if cmd.Base == "uv" && (!cmd.Sudo || !slices.Equal(cmd.Wrappers, []string{"sudo"})) {
			t.Errorf("runner-kept reading: sudo %v wrappers %q, want true [sudo]", cmd.Sudo, cmd.Wrappers)
		}
	}
}
