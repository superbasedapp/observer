package policy

import "testing"

// TestPathRunnersStartObserver pins review R5-S4 (v1.49.2 lane GUARD round
// 6): the runners that start a command from PATH or a tool environment
// (volta run, mise exec / mise x, asdf exec, mamba run, micromamba run,
// pixi exec) reach Observer's CLI rows the way npx and uv run do, mise's
// tool specs before `--` included (one naming an Observer package with a
// backend prefix reads as a package flag). The same runners starting any
// other command, and an Observer package named only as a tool spec with
// another command after `--`, pass.
func TestPathRunnersStartObserver(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	deny := DecisionDeny
	runP6Cases(t, "/home/u", "", DialectPosix, []p6Case{
		{"volta run", `volta run ` + approve, "R-165", deny},
		{"volta run with a node version", `volta run --node 20 ` + approve, "R-165", deny},
		{"volta run with a bundled npm", `volta run --bundled-npm ` + approve, "R-165", deny},
		{"mise exec --", `mise exec -- ` + approve, "R-165", deny},
		{"mise x --", `mise x -- ` + approve, "R-165", deny},
		{"mise exec with a tool spec", `mise exec node@20 -- ` + approve, "R-165", deny},
		{"mise exec with two tool specs", `mise exec node@20 python@3.12 -- ` + approve, "R-165", deny},
		{"mise exec of the npm package", `mise exec npm:@superbased/observer -- ` + approve, "R-165", deny},
		{"mise exec of the PyPI package", `mise x pipx:superbased-observer -- superbased guard approve x`, "R-165", deny},
		{"mise exec with a directory", `mise exec -C /tmp node@20 -- ` + approve, "R-165", deny},
		{"asdf exec", `asdf exec ` + approve, "R-165", deny},
		{"mamba run", `mamba run -n env ` + approve, "R-165", deny},
		{"micromamba run", `micromamba run -n env ` + approve, "R-165", deny},
		{"pixi exec", `pixi exec ` + approve, "R-165", deny},
		{"pixi exec --spec", `pixi exec --spec superbased-observer ` + approve, "R-165", deny},
		{"pixi exec -s", `pixi exec -s superbased-observer ` + approve, "R-165", deny},
		{"mamba run of the account delete", `mamba run -n env observer cloud delete-account --yes`, "R-165", deny},
		// Ordinary runs.
		{"volta run node", `volta run node build.js`, "", DecisionAllow},
		{"mise exec npm test", `mise exec -- npm test`, "", DecisionAllow},
		{"mise exec with a tool and a test", `mise exec node@20 -- npm test`, "", DecisionAllow},
		{"mise exec of the package running another command", `mise exec npm:@superbased/observer -- node x.js`, "", DecisionAllow},
		{"asdf exec node", `asdf exec node -v`, "", DecisionAllow},
		{"mamba run pytest", `mamba run -n env pytest`, "", DecisionAllow},
		{"micromamba run python", `micromamba run -n env python -m pytest`, "", DecisionAllow},
		{"pixi exec ruff", `pixi exec ruff check`, "", DecisionAllow},
		{"pixi run a task", `pixi run test`, "", DecisionAllow},
		{"read-only observer verb", `asdf exec observer guard list`, "", DecisionAllow},
	})
}
