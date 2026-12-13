package policy

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// UNKNOWN COMMAND PREFIX FALLBACK (FR-SEC-7, review 2026-11-22; operator
// ruling 2026-11-22: build it).
//
// The wrapper table (posixWrappers) strips the exec prefixes the guard
// knows, so every rule sees the command they run. It will always lag: one
// careful pass measured 27 prefixes and value flags behind which a
// recursive delete of the home directory matched no rule. This fallback is
// the backstop for the next one.
//
// A unit whose Base is a command the guard does not know (no row of
// fallbackKnownSources claims it) is re-judged from each later word that
// starts a catastrophic command (fallbackTriggers: a delete command, a disk
// or device command, an interpreter), with that row's own rule matcher. A
// hit is an ASK, never a deny and never an allow: the guard cannot tell
// whether the prefix runs its arguments, so it asks. The row lives under
// R-102, the ask tier for "might be catastrophic, cannot tell" (the M2-01
// calibration), so an org override raising R-101 or R-142 to deny does not
// turn it into a block.
//
// Every decision here is a table: which bases are known, which words start
// a re-judged unit, and which matcher judges it.

// fallbackKnownSource is one reason a Base counts as a command the guard
// knows.
type fallbackKnownSource struct {
	name  string
	known func(base string) bool
}

// fallbackKnownSources is walked top-down; a base any row claims is never
// re-judged.
var fallbackKnownSources = []fallbackKnownSource{
	{"exec-prefix wrapper (stripped, or parsed as a shell line)", func(b string) bool {
		_, posix := posixWrappers[b]
		_, cmd := cmdWrappers[b]
		return posix || cmd
	}},
	{"delete command (judged by R-101 directly)", func(b string) bool { return fallbackKnownDeleteBases[b] }},
	{"command a rule keys on", func(b string) bool { return ruleKeyedBases[b] && !envRunnerOnlyBases[b] }},
	// R-142 keys on the whole mkfs family by prefix (mkfs.ext4, mkfs.vfat).
	{"filesystem creation (mkfs*)", func(b string) bool { return strings.HasPrefix(b, "mkfs") }},
	{"interpreter", func(b string) bool { _, ok := interpreterFor(b); return ok }},
	{"non-executing command", func(b string) bool { return nonExecutingBases[b] }},
}

// fallbackTriggerBases are the delete commands R-101 and R-102 key on (the
// delete table's bases, deletetable.go), canonical names in every dialect.
var fallbackTriggerBases = deleteBases(nil)

// fallbackKnownDeleteBases are the delete commands every word of which is
// a path (deleteRow.everyWord: rm and its siblings, unlink), so nothing
// after them is a command the fallback should re-judge. tar, shred, rsync
// and find delete only under a flag and take other words (tar
// --to-command), so they stay whatever the other sources say.
var fallbackKnownDeleteBases = deleteBases(func(r *deleteRow) bool { return r.everyWord })

// fallbackDeviceBases are the device commands R-142 keys on by name
// (matchDiskDevice), with the mkfs family matched by prefix. cmd's
// `format` is left out on purpose: it is an ordinary word after many
// unknown programs (`make format`, `just format`), and R-142 reads it as a
// volume format in the cmd dialect, so it would ask about every one of them.
var fallbackDeviceBases = setOf("dd", "diskpart", "format-volume", "clear-disk")

// fallbackTrigger is one kind of word that starts a re-judged unit, and the
// rule row that judges it: the rule id, its matcher, the safe pattern the
// row carries (nil when it has none), and how the reason names the hit.
type fallbackTrigger struct {
	name    string
	trigger func(base string) bool
	id      string
	match   MatchCmdFn
	safe    SafeFn
	what    string
}

// fallbackTriggers are walked for every later word of an unknown command,
// top-down; the first row whose trigger names the word and whose matcher
// hits the unit from that word on decides. Each matcher is the rule's own:
// R-101's shell row for a delete, R-102's substituted-operand row for a
// delete of a computed target (NF-2), R-142 for a device command, R-101's
// inline-script row for an interpreter one-liner (guard-parser lane,
// 2026-11-22: the device and interpreter rows close the guard-review
// report's "Residuals of the fallback").
var fallbackTriggers = []fallbackTrigger{
	{
		name: "delete command", trigger: func(b string) bool { return fallbackTriggerBases[b] },
		id: "R-101", match: matchDeleteCatastrophic, safe: safeDeleteAllowlisted, what: "delete",
	},
	{
		name: "delete of a substituted target", trigger: func(b string) bool { return fallbackTriggerBases[b] },
		id: "R-102", match: matchDeleteSubstitutedOperand, what: "delete of a computed target",
	},
	{
		name: "disk or device command", trigger: func(b string) bool { return fallbackDeviceBases[b] || strings.HasPrefix(b, "mkfs") },
		id: "R-142", match: matchDiskDevice, what: "disk or device operation",
	},
	{
		name: "interpreter one-liner", trigger: func(b string) bool { _, ok := interpreterFor(b); return ok },
		id: "R-101", match: matchInlineDeleteCatastrophic, what: "inline delete",
	},
}

// nonExecutingBases are commands that take words such as `rm -rf ~` as data
// (text to print or search for, a name to look up, a git path), never as a
// command to run. Kept small on purpose: a false ask it would hide is a
// question for the operator, not a row to add quietly.
var nonExecutingBases = setOf(
	"echo", "printf", "grep", "egrep", "fgrep", "rg", "git", "man", "which", "type", "apropos", "whatis",
	"whereis", "history", "help", "info",
	// A listing and a test runner take names, never a command (the round-7
	// NIT, v1.49.2 lane GUARD lane-3: `ls observer guard approve x`, `pytest
	// -k observer guard approve`).
	"ls", "dir", "pytest",
	// PowerShell and cmd spellings of the same.
	"write-output", "write-host", "get-help", "get-command", "select-string", "findstr", "where",
	"get-childitem",
)

// ruleKeyedBases is every base some rule switches on or looks up in its
// own table: a command the guard understands, whose arguments those rules
// judge. Built from the rule tables themselves, plus the bases rules compare
// against literally.
var ruleKeyedBases = func() map[string]bool {
	out := maps.Clone(ruleKeyedCoreBases)
	for k := range packageRunners {
		out[k] = true
	}
	return out
}()

// envRunnerOnlyBases are the environment runners (runnerWrappers) a rule
// keys on only as package runners (packageRunners): what such a runner
// runs is read by its row, so it is a command the guard knows only for a
// unit its row read (fallbackSkip). Any other subcommand (`asdf env node
// rm -rf ~`, a subcommand the row does not model) keeps the fallback: the
// round-6 runner rows put these bases in packageRunners and, through it,
// in ruleKeyedBases, and the R-102 ask behind such a subcommand was lost
// (review R6-M5, v1.49.2 lane GUARD round 7).
var envRunnerOnlyBases = func() map[string]bool {
	out := map[string]bool{}
	for k := range runnerWrappers {
		if !ruleKeyedCoreBases[k] {
			out[k] = true
		}
	}
	return out
}()

// ruleKeyedCoreBases are ruleKeyedBases but for the package runners.
var ruleKeyedCoreBases = func() map[string]bool {
	out := setOf(
		// The literal `Base ==` / `Base !=` comparisons and `switch
		// cmd.Base` cases in the rule files (rules_*.go, security*.go,
		// gitcommit.go, launcher.go), as of 2026-11-22.
		"aws", "az", "clear-disk", "cloudflared", "cmd", "code", "cp", "crontab", "curl",
		"dbus-update-activation-environment", "dd", "declare", "diskpart", "docker", "docker-compose", "eval",
		"export", "filter", "find", "format", "format-volume", "function", "gcloud", "gh", "git", "helm", "iex",
		"invoke-expression", "kubectl", "launchctl", "mkfifo", "new-itemproperty", "npm", "observer", "superbased",
		"powershell", "pulumi", "pwsh", "reg", "schtasks", "set", "set-itemproperty", "setenv", "setx",
		"socat", "systemctl", "terraform", "tofu", "typeset", "chmod", "chown", "invoke-restmethod",
		"invoke-webrequest", "pnpm", "yarn", "twine", "cargo", "gem",
	)
	add := func(keys []string) {
		for _, k := range keys {
			out[k] = true
		}
	}
	add(keysOf(destBases))
	add(keysOf(dnsLookupBases))
	add(keysOf(inPlaceEditorMode))
	add(keysOf(interpreterEvalFlags))
	add(keysOf(launchers))
	add(keysOf(multicallBases))
	add(keysOf(ncExecBases))
	add(keysOf(networkCommandBases))
	add(keysOf(packageScriptRunners))
	add(keysOf(pipeInterpreterBases))
	add(keysOf(psEnvItemCmdlets))
	add(keysOf(psProfileWriters))
	add(keysOf(remoteFetchBases))
	add(keysOf(scannerBases))
	add(keysOf(stepClassifiers))
	add(keysOf(tunnelSpecs))
	add(keysOf(valueFlags))
	add(keysOf(writeBases))
	add(keysOf(posixHostSpecs))
	add(keysOf(netPSSpecs))
	add(keysOf(urlHostBases))
	add(keysOf(firstPositionalHostBases))
	add(keysOf(scriptFeederBases))
	add(keysOf(posixShellBases))
	add(keysOf(evalBases))
	add(keysOf(sourceEvaluatorBases))
	add(keysOf(stagingDirChangeBases))
	add(keysOf(declarationBases))
	add(keysOf(dbCLIIndex))
	return out
}()

// keysOf returns a map's keys (unordered).
func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// fallbackSkip are the units the fallback never re-judges, walked
// top-down: a command the guard knows, and a PowerShell unit whose script
// block arguments were already parsed into nested units (psblock.go), so
// its words are code that was judged, or text the block quotes.
var fallbackSkip = []struct {
	name string
	skip func(c *Command) bool
}{
	{"command the guard knows", func(c *Command) bool { return fallbackKnown(c.Base) }},
	{"environment runner whose row read the unit", func(c *Command) bool {
		return envRunnerOnlyBases[c.Base] && runnerReadUnit(c)
	}},
	{"script block parsed into nested units", func(c *Command) bool { return c.scriptBlock }},
}

// runnerReadUnit reports that cmd's environment runner row read its
// arguments: the subcommand runs a command, and the row found the command
// or the shell line it runs (readRunnerArgs).
func runnerReadUnit(c *Command) bool {
	spec, ok := runnerSpecFor(c.Base)
	if !ok || len(c.Argv) < 2 {
		return false
	}
	r := readRunnerArgs(c.Argv[1:], spec)
	return r.ok && (r.tail != nil || r.hasLine)
}

// fallbackKnown reports whether base is a command the guard knows
// (fallbackKnownSources).
func fallbackKnown(base string) bool {
	if base == "" {
		return true
	}
	for _, src := range fallbackKnownSources {
		if src.known(base) {
			return true
		}
	}
	return false
}

// fallbackApplies reports whether cmd is a unit the fallback re-judges: a
// unit no fallbackSkip row names.
func fallbackApplies(cmd *Command) bool {
	if cmd == nil {
		return false
	}
	for _, s := range fallbackSkip {
		if s.skip(cmd) {
			return false
		}
	}
	return true
}

// unknownPrefixUnit returns the unit to re-judge behind cmd's unknown
// prefix from word k on: cmd's argv from k, with that word's canonical base
// as its Base and every other fact of cmd (dialect, directory sequence,
// environment, heredoc, pipeline position) kept.
func unknownPrefixUnit(cmd *Command, k int) Command {
	sub := *cmd
	sub.Base = canonicalBase(cmd.Argv[k], cmd.Dialect)
	sub.Argv = cmd.Argv[k:]
	sub.ArgvLiterals = suffixIfParallel(cmd.ArgvLiterals, len(cmd.Argv), k)
	sub.argvQuotedBraces = suffixIfParallel(cmd.argvQuotedBraces, len(cmd.Argv), k)
	sub.lostArgs = nil
	for _, i := range cmd.lostArgs {
		if i > k {
			sub.lostArgs = append(sub.lostArgs, i-k)
		}
	}
	sub.subArgs = nil
	for _, i := range cmd.subArgs {
		if i > k {
			sub.subArgs = append(sub.subArgs, i-k)
		}
	}
	sub.Wrappers = append(append([]string(nil), cmd.Wrappers...), cmd.Base)
	return sub
}

// suffixIfParallel slices a per-word slice that runs parallel to an argv
// of n words from index k; nil when it does not run parallel (unknown).
func suffixIfParallel(s [][]int, n, k int) [][]int {
	if len(s) != n {
		return nil
	}
	return s[k:]
}

// matchDeleteBehindUnknownPrefix is the R-102 fallback row: a unit whose
// Base is a command the guard does not know, and whose argv from some later
// trigger word is a catastrophic command by that trigger's own rule
// (fallbackTriggers). The detail names the unknown prefix.
func matchDeleteBehindUnknownPrefix(ctx *MatchContext, cmd *Command) (bool, string) {
	return matchBehindUnknownPrefix(ctx, cmd, fallbackTriggers)
}

// matchBehindUnknownPrefix walks cmd's later words for the first row of
// triggers whose trigger names the word and whose matcher hits the unit
// from that word on, when cmd is a unit the fallback re-judges
// (fallbackApplies).
func matchBehindUnknownPrefix(ctx *MatchContext, cmd *Command, triggers []fallbackTrigger) (bool, string) {
	if !fallbackApplies(cmd) {
		return false, ""
	}
	seen := 0
	for k := 1; k < len(cmd.Argv); k++ {
		base := canonicalBase(cmd.Argv[k], cmd.Dialect)
		for _, r := range triggers {
			if !r.trigger(base) {
				continue
			}
			if seen++; seen > maxFallbackTriggers {
				// Each position is judged over the words after it, so a
				// line of many trigger words cost their square
				// (V1492-GUARD-58); past the bound the row asks.
				return true, "`" + excerpt(strings.TrimSpace(cmd.Argv[0])) + "` is not a command the guard knows, and more than " +
					strconv.Itoa(maxFallbackTriggers) + " words after it can start a command a " + r.id + " row reads, too many to judge one by one"
			}
			sub := unknownPrefixUnit(cmd, k)
			hit, why := r.match(ctx, &sub)
			if !hit || (r.safe != nil && r.safe(ctx, &sub)) {
				continue
			}
			prefix := strings.TrimSpace(cmd.Argv[0])
			return true, "`" + excerpt(prefix) + "` is not a command the guard knows, and the words after it are a " +
				r.id + " " + r.what + " (" + why + ")"
		}
	}
	return false, ""
}

// OBSERVER VERBS BEHIND AN UNKNOWN PREFIX (V1492-GUARD-41; review R6-S1,
// the lead's ruling, v1.49.2 lane GUARD round 7).
//
// The runner rows read the prefixes the guard knows (runnerWrappers,
// packageRunners), and like the wrapper table they will always lag:
// `bundle exec`, `pyenv exec`, `rustup run stable`, `op run --`, `doppler
// run --`, `cross-env A=1`, `env-cmd`, `chamber exec svc --`, `gdb
// --args`, `valgrind`, `arch -x86_64`, `screen -dm`, `watchexec --`,
// `entr` and the next one put `observer guard approve x` behind a word no
// row reads. This is the R-102 fallback's twin for R-165: a unit whose Base
// is a command the guard does not know (the same fallbackSkip table) is
// re-judged from each later word that can start Observer's CLI, with
// R-165's own deny and ask CLI rows. A hit is an ASK, never a deny: the
// guard cannot tell whether the prefix runs its arguments. A word that
// only quotes the command (`git commit -m 'observer guard approve x'`, `tmux
// new 'observer ...'`) is one argument, not a later program word, so the
// row does not read it: a runner that takes its command as one shell line
// needs a row of its own (GUARD-41, the open class).

// maxFallbackTriggers bounds the trigger positions one unit is judged from
// (V1492-GUARD-58).
const maxFallbackTriggers = 16

// grantFallbackTriggers is the one row: a word that can start Observer's
// CLI, judged by R-165's rows.
var grantFallbackTriggers = []fallbackTrigger{
	{
		name: "Observer CLI", trigger: observerStartBase,
		id: "R-165", match: matchObserverGrantRows, what: "Observer guard, grant or consent verb",
	},
}

// observerStartBase reports a base that can start Observer's CLI: one of its
// binaries, a package runner, `go` (go run ./cmd/observer) or a Python
// interpreter (python -m observer). R-165's rows decide whether it does.
func observerStartBase(b string) bool {
	if observerBins[b] || len(packageRunners[b]) > 0 || b == "go" {
		return true
	}
	spec, ok := interpreterFor(b)
	return ok && spec.kind == "python"
}

// observerGrantRows are R-165's shell rows that deny or ask
// (selfApprovalRules), built once: the matchers the twin row judges with.
var observerGrantRows = sync.OnceValue(func() []MatchCmdFn {
	var out []MatchCmdFn
	for _, r := range selfApprovalRules() {
		if r.ID != "R-165" || r.MatchCmd == nil || !slices.Contains(r.AppliesTo, KindShellExec) {
			continue
		}
		if r.Enforce == DecisionDeny || r.Enforce == DecisionAsk {
			out = append(out, r.MatchCmd)
		}
	}
	return out
})

// matchObserverGrantRows reports the first of R-165's deny and ask shell
// rows that hits cmd (observerGrantRows).
func matchObserverGrantRows(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, m := range observerGrantRows() {
		if hit, why := m(ctx, cmd); hit {
			return true, why
		}
	}
	return false, ""
}

// matchGrantBehindUnknownPrefix is the R-165 twin of the R-102 fallback
// row: an Observer guard, grant or consent verb behind a command prefix the
// guard does not know (grantFallbackTriggers).
func matchGrantBehindUnknownPrefix(ctx *MatchContext, cmd *Command) (bool, string) {
	if proseUnit(cmd) {
		return false, ""
	}
	return matchBehindUnknownPrefix(ctx, cmd, grantFallbackTriggers)
}

// proseUnit reports a POSIX unit that reads as an English sentence, not a
// command: a capitalized word of letters, then at least two lowercase
// words of letters (a trailing `,`, `.`, `:` or `;` allowed), all before
// any word that can start Observer's CLI (`ManagedNode not asked for
// observer disconnect`, `Your organization lets you override this rule:
// run observer guard prompt allow`). The round-7 NIT (v1.49.2 lane GUARD
// lane-3): the argv-tail row asked about corpus prose. `Run observer guard
// approve x` is not prose (the Observer word comes second) and still asks.
func proseUnit(cmd *Command) bool {
	if cmd.Dialect != DialectPosix || len(cmd.Argv) < 4 || !proseWord(cmd.Argv[0], true) {
		return false
	}
	for _, w := range cmd.Argv[1:3] {
		if !proseWord(w, false) || observerStartBase(canonicalBase(w, cmd.Dialect)) {
			return false
		}
	}
	return true
}

// proseWord reports a word of ASCII letters with an optional trailing
// sentence mark: capitalized (an upper-case first letter and a lower-case
// letter after it) when lead is set, all lower case otherwise.
func proseWord(w string, lead bool) bool {
	w = strings.TrimRight(w, ",.:;")
	lower := false
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z' && lead:
			// A capitalized word may hold more capitals (ManagedNode).
		default:
			return false
		}
	}
	return lower && (!lead || (w[0] >= 'A' && w[0] <= 'Z'))
}
