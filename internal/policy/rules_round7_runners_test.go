package policy

import "testing"

// TestMiseLineFlagAttachedAndClustered pins review R6-M4 (v1.49.2 lane
// GUARD round 7): clap reads mise's -c with its value attached and in a
// cluster of short flags, so the line is read in those spellings too. A
// letter that takes a value before it takes the rest of the word
// (`-Eproduction`), and benign lines still pass.
func TestMiseLineFlagAttachedAndClustered(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		sh("exec attached", `mise exec -c'`+approve+`'`, "R-165", deny),
		sh("x attached", `mise x -c'`+approve+`'`, "R-165", deny),
		sh("quiet cluster", `mise exec -qc '`+approve+`'`, "R-165", deny),
		sh("yes cluster", `mise x -yc 'rm -rf ~'`, "R-101", deny),
		sh("three-letter cluster", `mise x -qyc 'rm -rf ~'`, "R-101", deny),
		sh("cluster attached", `mise x -qc'rm -rf ~'`, "R-101", deny),
		sh("cluster with =", `mise x -qc='rm -rf ~'`, "R-101", deny),
		sh("unknown letter in the cluster", `mise x -Zc 'rm -rf ~'`, "R-101", deny),
		sh("spaced flag", `mise x -c '`+approve+`'`, "R-165", deny),
		sh("long flag", `mise x --command='`+approve+`'`, "R-165", deny),
		sh("value letter then command", `mise x -Eproduction -- rm -rf ~`, "R-101", deny),
		// V1492-GUARD-60 (lane-3): the line flag after a tool spec.
		sh("after a spec", `mise exec node@20 -c '`+approve+`'`, "R-165", deny),
		sh("cluster after a spec", `mise x python@3.12 -qc 'rm -rf ~'`, "R-101", deny),
		{"powershell cluster", DialectPowerShell, `mise x -qc '` + approve + `'`, "R-165", deny},
		sh("value letter", `mise x -Eproduction -- npm test`, "", allow),
		sh("benign cluster", `mise x -qc 'npm test'`, "", allow),
		sh("jobs attached", `mise x -j4 -- npm test`, "", allow),
		sh("tool spec", `mise x node@20 -- npm test`, "", allow),
	})
}

// TestRunnerSubcommandsKeepTheBackstop pins review R6-M5 (v1.49.2 lane
// GUARD round 7, a lane regression): `asdf env <shim> <command>` and
// `hatch env run` run their command and have runner rows, and a runner
// subcommand no row models keeps the R-102 ask behind it, because a
// runner counts as a command the guard knows only for a unit its row
// read.
func TestRunnerSubcommandsKeepTheBackstop(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	deny, ask, allow := DecisionDeny, DecisionAsk, DecisionAllow
	runStmtCases(t, []stmtCase{
		sh("asdf env removal", `asdf env node rm -rf ~`, "R-101", deny),
		sh("asdf env approval", `asdf env node `+approve, "R-165", deny),
		sh("hatch env run removal", `hatch env run -- rm -rf ~`, "R-101", deny),
		sh("hatch env run with an environment", `hatch env run -e test -- rm -rf ~`, "R-101", deny),
		sh("hatch env run with no dashes", `hatch env run -e test rm -rf ~`, "R-101", deny),
		sh("hatch env run approval", `hatch env run -- `+approve, "R-165", deny),
		{"powershell asdf env", DialectPowerShell, `asdf env node rm -rf ~`, "R-101", deny},
		{"cmd hatch env run", DialectCmd, `hatch env run -- ` + approve, "R-165", deny},
		sh("unmodelled asdf subcommand", `asdf plugin add nodejs rm -rf ~`, "R-102", ask),
		sh("unmodelled uv subcommand", `uv frobnicate rm -rf ~`, "R-102", ask),
		sh("unmodelled mise subcommand", `mise frobnicate rm -rf ~`, "R-102", ask),
		sh("asdf env with no command", `asdf env node`, "", allow),
		sh("asdf exec", `asdf exec node --version`, "", allow),
		sh("hatch env run tests", `hatch env run -i py=3.12 -- pytest`, "", allow),
		sh("hatch env create", `hatch env create`, "", allow),
		sh("uv pip install", `uv pip install requests`, "", allow),
		sh("uv add", `uv add rm`, "", allow),
		sh("asdf install", `asdf install nodejs latest`, "", allow),
		sh("conda install", `conda install -y numpy`, "", allow),
	})
}
