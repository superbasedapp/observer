package policy

import (
	"slices"
	"strings"
)

// ENVIRONMENT RUNNERS AS WRAPPERS (v1.49.2 lane GUARD round 6, the lead's
// ruling on the environment runners, the class and reason of review P8).
//
// A runner that starts a command from PATH inside a project or tool
// environment (`uv run`, `poetry run`, `conda run -n x`, `mise exec --`)
// runs its argv the way `env` or `nice` does, so it is stripped like them
// and every rule sees the command after it: before this, `uv run rm -rf
// ~`, `poetry run rm -rf ~/.claude`, `pipenv run bash -c 'rm -rf ~'` and
// `uv run bash -c 'observer guard approve x'` matched no row. Each row
// names the subcommand words that run a command and the runner's own
// options; a runner whose subcommand is not one of them (`uv pip install`,
// `poetry add`) is left as it is.
//
// Deny-biased where the options cannot be read: an option the row does not
// know may take the next word as its value, so the command is read both
// ways (the next word, and the word after it); a word the shell expands
// where the command would be may be options (`uv run $FLAGS rm -rf ~`), so
// the words after it are read as the command too. Each extra reading is
// one more unit one level down (processUnit), bounded by
// maxRunnerReadings, the unwrap depth and the shared expansion budget; past
// any of them the unit is Unanalyzed (R-157 denies).
//
// The package runners that install a package and run its own executable
// (`npx`, `uvx`, `uv tool run`, `pipx run`, `bunx`, `pnpm dlx`, `yarn
// dlx`, `npm exec`) are not here: the operand names a package, not a PATH
// command, and they keep their reading of Observer's CLI (packageRunners).
// `nix run`, `nix develop -c` and `corepack` are ledgered (V1492-GUARD-41).

// runnerSpec is one environment runner row.
type runnerSpec struct {
	// verbs are the subcommand word sequences after which the runner
	// runs its argv; options may come before, between and after them.
	verbs [][]string
	// argFlags take the next word as their value (or an attached `=`
	// value, or, for a short flag, the rest of the word).
	argFlags map[string]bool
	// boolFlags take no value.
	boolFlags map[string]bool
	// lineFlags take a shell line as their value (`mise exec -c LINE`):
	// the runner is not stripped and analyzeNested parses the line.
	lineFlags map[string]bool
	// specsBeforeDashes: the operands before `--` are tool specs, and the
	// command follows `--` (`mise exec node@20 -- npm test`); with no
	// `--` there is no command.
	specsBeforeDashes bool
	// envPrefix: the command word may carry an environment name and a
	// colon (`hatch run test:pytest`), so the part after the colon is read
	// as the command too.
	envPrefix bool
	// chdir are the options that set the directory the command runs in
	// (wrapperChdir).
	chdir map[string]bool
	// operands are, per subcommand (its words joined), the operands that
	// come before the command: `asdf env <shim> <command>`.
	operands map[string]int
}

// uvRunFlags are uv's global options and uv run's (uv 0.9 `uv run --help`).
var uvRunFlags = runnerSpec{
	verbs: [][]string{{"run"}},
	argFlags: setOf("--with", "-w", "--with-editable", "--with-requirements", "-p", "--python", "--package",
		"--env-file", "--directory", "--project", "--extra", "--no-extra", "--group", "--no-group", "--only-group",
		"--index", "--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
		"--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--fork-strategy", "--exclude-newer",
		"--exclude-newer-package", "--link-mode", "-C", "--config-setting", "--config-settings-package",
		"--no-build-isolation-package", "--no-binary-package", "--no-build-package", "--reinstall-package", "-P",
		"--upgrade-package", "--refresh-package", "--cache-dir", "--python-preference", "--python-platform",
		"--config-file", "--color", "--allow-insecure-host", "--trusted-host"),
	boolFlags: setOf("-q", "--quiet", "-v", "--verbose", "-n", "--no-cache", "--offline", "--native-tls", "--no-progress",
		"--no-config", "--frozen", "--locked", "--no-sync", "--isolated", "--active", "--no-active", "--no-project",
		"--no-dev", "--dev", "--all-extras", "--all-groups", "--no-default-groups", "--only-dev", "--all-packages",
		"--exact", "--inexact", "-m", "--module", "-s", "--script", "--gui-script", "--no-editable", "--no-env-file",
		"-U", "--upgrade", "--refresh", "--reinstall", "--compile-bytecode", "--no-build-isolation", "--no-build",
		"--no-binary", "--no-sources", "--no-python-downloads", "--managed-python", "--no-managed-python", "--preview",
		"--no-preview", "--show-resolution", "-h", "--help"),
	chdir: setOf("--directory"),
}

// condaRunFlags are conda run's options (conda 24 `conda run --help`).
var condaRunFlags = runnerSpec{
	verbs:     [][]string{{"run"}},
	argFlags:  setOf("-n", "--name", "-p", "--prefix", "--cwd"),
	boolFlags: setOf("-v", "--verbose", "--dev", "--debug-wrapper-scripts", "--no-capture-output", "--live-stream", "-h", "--help"),
	chdir:     setOf("--cwd"),
}

// micromambaRunFlags are micromamba run's options, which mamba 2 shares.
var micromambaRunFlags = runnerSpec{
	verbs: [][]string{{"run"}},
	argFlags: setOf("-n", "--name", "-p", "--prefix", "-r", "--root-prefix", "-a", "--attach", "--cwd", "--label",
		"-e", "--env", "--rc-file"),
	boolFlags: setOf("-d", "--detach", "--clean-env", "-v", "--verbose", "-q", "--quiet", "--json", "-y", "--yes",
		"--no-rc", "--no-env", "-h", "--help"),
	chdir: setOf("--cwd"),
}

// runnerWrappers are the environment runner rows, read in every dialect
// (a Windows command line can arrive tagged with any, cmdWrappers).
var runnerWrappers = map[string]runnerSpec{
	"uv": uvRunFlags,
	"poetry": {
		verbs:     [][]string{{"run"}},
		argFlags:  setOf("-P", "--project", "-C", "--directory"),
		boolFlags: setOf("-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-n", "--no-interaction", "--ansi", "--no-ansi", "--no-plugins", "--no-cache", "-h", "--help"),
		chdir:     setOf("-C", "--directory"),
	},
	"pipenv": {
		verbs:     [][]string{{"run"}},
		argFlags:  setOf("--python"),
		boolFlags: setOf("-v", "--verbose", "-q", "--quiet", "--clear", "--site-packages", "--system", "-h", "--help"),
	},
	"pdm": {
		verbs:     [][]string{{"run"}},
		argFlags:  setOf("-p", "--project", "--skip", "--venv"),
		boolFlags: setOf("-g", "--global", "-l", "--list", "-j", "--json", "-s", "--site-packages", "--recreate", "-v", "--verbose", "-q", "--quiet", "-I", "--ignore-python", "-h", "--help"),
	},
	"hatch": {
		// `hatch env run` runs its arguments in each environment it
		// selects (-e, -i, -x, -f), as `hatch run` does in one (review
		// R6-M5, round 7).
		verbs: [][]string{{"run"}, {"env", "run"}},
		argFlags: setOf("-e", "--env", "-p", "--project", "--data-dir", "--cache-dir", "--config",
			"-i", "--include", "-x", "--exclude", "-f", "--filter"),
		boolFlags: setOf("-v", "--verbose", "-q", "--quiet", "--color", "--no-color", "--interactive", "--no-interactive",
			"--force-continue", "--ignore-compat", "-h", "--help"),
		envPrefix: true,
	},
	"rye": {
		verbs:     [][]string{{"run"}},
		argFlags:  setOf("--pyproject"),
		boolFlags: setOf("-l", "--list", "-v", "--verbose", "-q", "--quiet", "-h", "--help"),
	},
	"conda":      condaRunFlags,
	"mamba":      micromambaRunFlags,
	"micromamba": micromambaRunFlags,
	"pixi": {
		verbs: [][]string{{"run"}, {"exec"}},
		argFlags: setOf("-e", "--environment", "--manifest-path", "-s", "--spec", "-w", "--with", "-c", "--channel",
			"-p", "--platform", "--color", "--auth-file", "--skip", "--concurrent-solves", "--concurrent-downloads",
			"--pypi-keyring-provider"),
		boolFlags: setOf("--frozen", "--locked", "--no-install", "--clean-env", "--skip-deps", "-n", "--dry-run",
			"--revalidate", "--force-activate", "--no-progress", "-v", "--verbose", "-q", "--quiet", "--force-reinstall",
			"--no-modify-ps1", "--tls-no-verify", "-h", "--help"),
	},
	"mise": {
		verbs:             [][]string{{"exec"}, {"x"}},
		argFlags:          setOf("-C", "--cd", "-E", "--env", "-j", "--jobs"),
		boolFlags:         setOf("-q", "--quiet", "-v", "--verbose", "-y", "--yes", "--raw", "--no-prepare", "--fresh-env", "--locked", "--silent", "-h", "--help"),
		lineFlags:         setOf("-c", "--command"),
		specsBeforeDashes: true,
		chdir:             setOf("-C", "--cd"),
	},
	// `asdf env <shim> <command>` runs the command in the environment the
	// shim runs in (review R6-M5, round 7).
	"asdf": {verbs: [][]string{{"exec"}, {"env"}}, operands: map[string]int{"env": 1}},
	"volta": {
		verbs:     [][]string{{"run"}},
		argFlags:  setOf("--node", "--npm", "--yarn", "--pnpm", "--env"),
		boolFlags: setOf("--bundled-npm", "--no-yarn", "--no-pnpm", "--verbose", "--quiet", "-h", "--help"),
	},
}

// maxRunnerReadings bounds the extra readings one unit's runners give
// (runnerRead.alts); past it the unit is Unanalyzed.
const maxRunnerReadings = 6

// runnerReading is one more place a runner's command may start: the argv
// tail, the first word cut at off bytes (hatch's `env:cmd`).
type runnerReading struct {
	tail []string
	off  int
}

// runnerRead is what readRunnerArgs read off a runner's arguments.
type runnerRead struct {
	// ok: the runner's subcommand is one that runs a command.
	ok bool
	// verb is the subcommand, for the wrapper's name (`uv run`).
	verb string
	// tail is where the command begins, nil when there is none.
	tail []string
	// line is the shell line a line option gives (hasLine).
	line    string
	hasLine bool
	// alts are the other places the command may begin (deny-biased);
	// overflow reports more than maxRunnerReadings of them.
	alts     []runnerReading
	overflow bool
}

// readRunnerArgs reads a runner's words after its base: its options and
// subcommand words (an option the row does not know may take the next
// word, so a word after one that is no subcommand is passed over as its
// value), then its options after the subcommand and where its command
// begins (readRunnerCommand).
func readRunnerArgs(rest []string, spec runnerSpec) runnerRead {
	var matched []string
	pos := 0
	valueMaybe := false
	for matched == nil || pos < len(matched) {
		if len(rest) == 0 {
			return runnerRead{}
		}
		w := rest[0]
		switch {
		case w == "--":
			return runnerRead{}
		case len(w) > 1 && w[0] == '-':
			name, _, hasEq := strings.Cut(w, "=")
			valueMaybe = false
			switch {
			case spec.argFlags[name] && !hasEq && len(rest) > 1:
				rest = rest[2:]
				continue
			case !hasEq && !spec.argFlags[name] && !spec.boolFlags[name] && !spec.attachedValue(w):
				valueMaybe = true
			}
			rest = rest[1:]
		default:
			next := runnerVerbAt(spec.verbs, matched, pos, w)
			if next == nil && matched == nil && expandedRunnerWord(w) {
				return expandedRunnerVerb(rest, spec)
			}
			if next == nil {
				if !valueMaybe {
					return runnerRead{}
				}
				valueMaybe = false
				rest = rest[1:]
				continue
			}
			matched, pos, valueMaybe = next, pos+1, false
			rest = rest[1:]
		}
	}
	verb := strings.Join(matched, " ")
	if k := spec.operands[verb]; k > 0 {
		if len(rest) <= k {
			return runnerRead{}
		}
		rest = rest[k:]
	}
	n := 0
	out := readRunnerCommand(rest, spec, &n)
	out.ok, out.verb = true, verb
	out.overflow = n > maxRunnerReadings
	return out
}

// expandedRunnerVerb reads a runner whose word at the subcommand position
// the shell expands (rest[0]): it may be the subcommand (`uv $V rm -rf ~`)
// or options before it (`uv $OPTS run rm -rf ~`), so both readings are
// kept, the second as other readings (deny-biased). An options reading
// that gives a shell line cannot be kept as words, so the unit fails
// closed (overflow).
func expandedRunnerVerb(rest []string, spec runnerSpec) runnerRead {
	n := 0
	out := readRunnerCommand(rest[1:], spec, &n)
	out.ok, out.verb = true, rest[0]
	if opt := readRunnerArgs(rest[1:], spec); opt.ok {
		if opt.tail != nil {
			out.alts = append(out.alts, runnerReading{tail: opt.tail})
		}
		out.alts = append(out.alts, opt.alts...)
		out.overflow = out.overflow || opt.overflow || opt.hasLine
	}
	out.overflow = out.overflow || n > maxRunnerReadings
	return out
}

// readRunnerCommand reads a runner's options after its subcommand and
// returns where its command begins, with the other places it may begin:
// after an option the row does not know that takes the next word, and
// after a word the shell expands that is options (with a value or
// without). n counts the readings, bounding the walk.
func readRunnerCommand(rest []string, spec runnerSpec, n *int) runnerRead {
	var out runnerRead
	more := func(from []string) {
		if *n > maxRunnerReadings || len(from) == 0 {
			return
		}
		*n++
		r := readRunnerCommand(from, spec, n)
		if r.hasLine {
			// A shell line the other reading gives is read by analyzeNested
			// only for the first reading; this one is read as its words.
			out.alts = append(out.alts, runnerReading{tail: from})
			return
		}
		if r.tail != nil {
			out.alts = append(out.alts, runnerReading{tail: r.tail})
		}
		out.alts = append(out.alts, r.alts...)
	}
	rest, dashes, line := readRunnerOptions(rest, spec, &out, more)
	if line {
		return out
	}
	if spec.specsBeforeDashes && !dashes {
		// Tool specs before `--`, the row's line flags among them; the
		// command follows `--`.
		if v, ok := spec.lineAmongSpecs(rest); ok {
			out.line, out.hasLine = v, true
			return out
		}
		i := slices.Index(rest, "--")
		if i < 0 {
			return out
		}
		rest, dashes = rest[i+1:], true
	}
	if len(rest) == 0 {
		return out
	}
	out.tail = rest
	w := rest[0]
	if expandedRunnerWord(w) && !dashes {
		// The expansion may be options, with a value or without.
		more(rest[1:])
		if len(rest) > 1 {
			more(rest[2:])
		}
	}
	if i := envPrefixEnd(w); spec.envPrefix && i > 0 {
		out.alts = append(out.alts, runnerReading{tail: rest, off: i})
	}
	return out
}

// readRunnerOptions walks a runner's options after its subcommand: it
// returns the words after them and whether `--` ended them, or, when an
// option gives a shell line, sets it on out and reports line. An option
// the row does not know may take the next word: the reading after that
// word is handed to more.
func readRunnerOptions(rest []string, spec runnerSpec, out *runnerRead, more func([]string)) (tail []string, dashes, line bool) {
	for len(rest) > 0 {
		w := rest[0]
		if w == "--" {
			return rest[1:], true, false
		}
		if len(w) < 2 || w[0] != '-' {
			break
		}
		name, val, hasEq := strings.Cut(w, "=")
		switch {
		case spec.lineFlags[name] && hasEq:
			out.line, out.hasLine = val, true
			return nil, false, true
		case spec.lineFlags[name] && len(rest) > 1:
			out.line, out.hasLine = rest[1], true
			return nil, false, true
		}
		if v, ok := spec.clusterLine(w, rest[1:]); ok {
			out.line, out.hasLine = v, true
			return nil, false, true
		}
		switch {
		case spec.argFlags[name] && !hasEq && len(rest) > 1:
			rest = rest[2:]
			continue
		case !hasEq && len(rest) > 1 && !spec.known(w, name):
			more(rest[2:])
		}
		rest = rest[1:]
	}
	return rest, false, false
}

// lineAmongSpecs reads a line flag among a runner's tool specs before
// `--` (`mise exec node@20 -c LINE`, `mise x python@3.12 -qcLINE`; ledger
// V1492-GUARD-60, v1.49.2 lane GUARD lane-3): separate, after `=`,
// attached or in a cluster, as readRunnerOptions reads it before the first
// spec. An option taking a value passes over its value.
func (spec runnerSpec) lineAmongSpecs(words []string) (string, bool) {
	for i := 0; i < len(words) && words[i] != "--"; i++ {
		w := words[i]
		if len(w) < 2 || w[0] != '-' {
			continue
		}
		name, val, hasEq := strings.Cut(w, "=")
		switch {
		case spec.lineFlags[name] && hasEq:
			return val, true
		case spec.lineFlags[name] && i+1 < len(words):
			return words[i+1], true
		}
		if v, ok := spec.clusterLine(w, words[i+1:]); ok {
			return v, true
		}
		if spec.argFlags[name] && !hasEq {
			i++
		}
	}
	return "", false
}

// clusterLine reads a short option word that holds a line flag the way
// clap reads it (review R6-M4, v1.49.2 lane GUARD round 7): the flag with
// its value attached (`-cLINE`, `-c'LINE'`) or a cluster with it
// (`-qc LINE`, `-yc LINE`, `-qcLINE`). The letters before the flag are
// flags; the line is the rest of the word after it (an `=` dropped) or,
// when the flag ends the word, the next word (after). A letter before it
// that takes a value takes the rest of the word instead, so there is no
// line (`-Eproduction`); a letter the row does not know is read as a flag,
// deny-biased (clap refuses an option it does not know, so the cluster
// runs nothing else). ok is false for a word with no line flag.
func (spec runnerSpec) clusterLine(w string, after []string) (string, bool) {
	if len(spec.lineFlags) == 0 || len(w) < 3 || w[0] != '-' || w[1] == '-' {
		return "", false
	}
	for i := 1; i < len(w); i++ {
		short := "-" + w[i:i+1]
		switch {
		case spec.lineFlags[short]:
			if i+1 < len(w) {
				return strings.TrimPrefix(w[i+1:], "="), true
			}
			if len(after) > 0 {
				return after[0], true
			}
			return "", false
		case spec.argFlags[short]:
			return "", false
		}
	}
	return "", false
}

// known reports an option of the runner's table: one taking a value, a
// boolean one, a shell line option, or a short option with its value
// attached.
func (spec runnerSpec) known(w, name string) bool {
	return spec.argFlags[name] || spec.boolFlags[name] || spec.lineFlags[name] || spec.attachedValue(w)
}

// envPrefixEnd returns the offset after an environment name prefix on a
// runner's command word (hatch's `test:pytest`), 0 when there is none.
func envPrefixEnd(w string) int {
	i := strings.IndexByte(w, ':')
	if i <= 0 || i >= len(w)-1 || !isShellName(strings.ReplaceAll(w[:i], "-", "_")) {
		return 0
	}
	return i + 1
}

// runnerVerbAt returns the verb sequence of verbs that matched words before
// pos and has w at pos, nil when none.
func runnerVerbAt(verbs [][]string, matched []string, pos int, w string) []string {
	for _, v := range verbs {
		if pos >= len(v) || v[pos] != w {
			continue
		}
		if pos > 0 && !equalPrefix(v, matched, pos) {
			continue
		}
		return v
	}
	return nil
}

// equalPrefix reports that a and b agree on their first n words.
func equalPrefix(a, b []string, n int) bool {
	if len(a) < n || len(b) < n {
		return false
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// attachedValue reports a short value option written with its value in
// the same word (`-p3.12`, `-nenv`).
func (spec runnerSpec) attachedValue(w string) bool {
	return len(w) > 2 && w[1] != '-' && spec.argFlags[w[:2]]
}

// expandedRunnerWord reports a word where a runner's command would be that
// the shell expands, or a stripped substitution left empty: it may be the
// runner's own options.
func expandedRunnerWord(w string) bool {
	return w == "" || strings.ContainsAny(w, "$`") || strings.Count(w, "%") >= 2
}

// runnerSpecFor returns the runner row for a command word's base.
func runnerSpecFor(base string) (runnerSpec, bool) {
	spec, ok := runnerWrappers[base]
	return spec, ok
}

// runnerAltUnits returns the units of an environment runner's other
// readings (wrapperReadings.alts), each a suffix of u, and marks cmd
// Unanalyzed (fail closed, R-157) when there are more than
// maxRunnerReadings or they do not fit the unwrap depth or the shared
// expansion budget.
func runnerAltUnits(cmd *Command, u unit, r wrapperReadings, st parseState) []unit {
	if r.overflow || len(r.alts) > maxRunnerReadings {
		cmd.Unanalyzed = unanalyzedRunnerReadings
		return nil
	}
	if len(r.alts) == 0 {
		return nil
	}
	if st.depth >= maxUnwrapDepth {
		cmd.Unanalyzed = unanalyzedNestingLimit
		return nil
	}
	if !st.afford(len(r.alts)) {
		cmd.Unanalyzed = unanalyzedExpansionBudget
		return nil
	}
	out := make([]unit, 0, len(r.alts))
	for _, a := range r.alts {
		k := len(u.words) - len(a.tail)
		if k < 0 || k >= len(u.words) {
			continue
		}
		alt := u.suffix(k, a.off)
		alt.pathRun = true
		out = append(out, alt)
	}
	return out
}
