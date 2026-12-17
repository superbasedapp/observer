package policy

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// R-168 (lane cli-2, tracker PT-61, discovery
// docs/plans/discovery-cli-2026-11-03.md section 4.4): an agent starting
// another agent. Observer can launch a coding agent from its CLI (`observer
// launch`, the per-tool launcher verbs such as `observer claude`) and from
// the loopback dashboard's launch routes. An agent that runs one of those
// from its own shell fans out: the launched agent runs with the owner's
// credentials, spends the owner's budget and may itself launch more.
//
// The operator's ruling: an agent-started launch is opt-in, and the human is
// asked on EACH launch. So the rows ask in BOTH modes: their observe
// decision is ask too, because observe is the fresh-install default and a
// row that only flagged there would let every agent launch through on a
// default install. They deliberately do NOT carry Enforced: an enforced row
// makes the node's tool gate count as enforcing (Guard.GateEnforcement), so
// every tool call on an observe-mode node would fail closed when its hook
// times out or crashes; R-168 asks only while its hook runs, and a hook
// failure on an observe-mode node fails open as before (named residual,
// docs/guard.md "Agent-initiated launches"). Where the host cannot ask, the
// ask degrades to a deny (the hook-parity table,
// internal/guard/degradedask.go), and the deny text says the developer
// starts the run themselves.
//
// No grant lifts R-168 (AsksEveryUse): a local approval and an org grant
// would turn one yes into a standing pass for every later launch in that
// scope, which is exactly what "ask on each launch" rules out. And R-168 is
// in the integrity set (IsIntegrityRuleID): a layer below the org may not
// disable it or cap it at a flag, or an agent could lift the ask by
// editing a policy file it can reach.
//
// What the rows see: a shell command the agent's pre-tool hook judges. A
// launch the agent starts some other way (a script it wrote and then runs,
// a program that calls the attach endpoint) is not asked here; the daemon
// still records it as initiator agent with its parent session when the
// caller descends from a live agent session (cmd/observer
// launch_initiator.go), so the owner sees who launched what.

// agentLaunchCommand is one Observer CLI command that starts an agent or a
// harness of agents, beside the per-tool launcher verbs the guard layer
// injects (Config.LaunchVerbs).
type agentLaunchCommand struct {
	// path is the subcommand path.
	path []string
	// when, if set, narrows the row by the arguments a way cobra reaches
	// the path leaves the command to parse (cobraReadings), read through
	// its flags (flagThrough); the row matches on any way.
	when func(rest []string, f cliFlags) bool
	// desc names what the command starts, for the verdict detail.
	desc string
	// flags are the command's own flags, so its help is read the way its
	// flag parser reads it (helpThrough). Every row declares them (round 8
	// finding G: read on the whole line, `launch --model --help --model
	// sonnet codex` passed as help while --model took --help and codex
	// launched); cmd/observer TestSandboxVerbsGuardHelpMatchesCobra pins
	// them to each command's cobra flags.
	flags *cliFlags
}

// cliFlags are one Observer CLI command's own flags beyond
// observerValueFlags, for reading its help the way pflag parses its line
// (helpThrough): a flag that takes a value takes the next word, even a help
// flag (`--name --help` names a key "--help" and mints it).
type cliFlags struct {
	// value are the flags that take a value; boolean those that take none.
	value, boolean map[string]bool
	// stopsAtOperand marks a command whose flags stop at its first
	// operand, the command it runs (cobra's SetInterspersed(false)): every
	// word from that operand on is the command's, so a help flag there is
	// the command's own and never makes the invocation help only.
	stopsAtOperand bool
	// passthrough marks a command that reads its own line (cobra's
	// DisableFlagParsing: the per-tool launcher verbs, cmd/observer
	// splitLauncherArgs): only value holds flags that take a value, and only
	// those it declares do (not observerValueFlags); any other flag, and a
	// single-dash group, is the wrapped tool's and passes through taking no
	// value; the help flag is read over the whole line, the last setting
	// winning (passthroughHelp).
	passthrough bool
}

// agentLaunchCommands is the R-168 CLI table, one row per command; its
// completeness against the command tree is pinned in cmd/observer
// (TestEveryLaunchCommandAsks, lane cli-2 fixes-1).
var agentLaunchCommands = []agentLaunchCommand{
	{
		path: []string{"launch"}, desc: "launches an agent through the daemon",
		flags: &cliFlags{
			value:   setOf("--branch", "--model", "--profile", "--remote", "--sandbox", "--timeout", "--wait", "--workspace"),
			boolean: setOf("--detach", "--json"),
		},
	},
	{
		path: []string{"ide"}, desc: "opens an IDE or desktop app, an agent host, wrapped for the proxy",
		flags: &cliFlags{value: setOf("--proxy"), boolean: setOf("--dry-run")},
	},
	{
		path: []string{"benchmark", "run"}, desc: "drives agent harnesses on a spend run",
		// A spend run only: --confirm-spend set the way pflag reads it (a
		// value flag before it takes it as its value: `--judge-model
		// --confirm-spend` is no spend run). A line pflag refuses, or one
		// read past the cap, matches (deny-biased).
		when: func(rest []string, f cliFlags) bool {
			set, parsed := flagThrough(rest, f, "--confirm-spend", "")
			return !parsed || set
		},
		flags: &cliFlags{
			value:   setOf("--judge-model", "--proxy", "--root-dir"),
			boolean: setOf("--allow-unpriced", "--confirm-spend", "--ephemeral-daemon", "--isolate-if-needed", "--keep-workspaces"),
		},
	},
	// Confirming a launch the daemon holds for a human starts it (lane
	// cli-2 fixes-2, audit H-A): an agent's shell running it is asked about
	// like any launch, every time, and the daemon refuses a confirm it
	// traces to an agent as well.
	{
		path: []string{"terminals", "confirm"}, desc: "confirms a launch the daemon holds for a human, which starts it",
		flags: &cliFlags{boolean: setOf("--json")},
	},
	// `cloud-session worker run -- <agent>` (the cloud-agents line, Rail S
	// customer-run compute) runs the agent as its child behind a worker
	// proxy, like a launcher verb; customer compute is proven from the
	// environment, which the agent's own shell can set, so it is asked about
	// like any launch (fold of the cloud-agents line, P-230). `worker start`
	// only starts a background proxy and the vendor starts the agent.
	{
		path: []string{"cloud-session", "worker", "run"}, desc: "runs an agent as a child behind a worker proxy",
		flags: &cliFlags{value: setOf("--env", "--harness", "--port"), boolean: setOf("--json")},
	},
	// `sandbox org-shell resume <run>` takes over a held org sandbox box and
	// starts the agent in it through the tool's launcher verb, as a
	// foreground sandboxed launch does (fold audit H1, lane FX5). Its
	// sibling org-shell verbs (hold, discard, held, hold-on-end, fetch,
	// login, logout, status, check, opt-in, opt-out) start no agent.
	{
		path: []string{"sandbox", "org-shell", "resume"}, desc: "resumes a held org sandbox box and starts the agent in it",
		flags: &cliFlags{value: setOf("--tool")},
	},
	// `sandbox run -- <command>` and `sandbox shell` (SandHold, the
	// person's own CLI box; SANDHOLD-CLI-4) start a command, which may be an
	// agent, in a fresh box on the person's SandHold account: it spends box
	// minutes and runs under the person's key, so an agent's shell is asked
	// about them like any launch. Printing help starts nothing, read
	// through each verb's own flags (a flag that takes a value takes a help
	// word after it as that value: `sandbox shell --shell -h` opens a box),
	// and run's flags stop at the command it runs, so `sandbox run sh -c x
	// --help` runs sh with --help: only a help flag before the command is
	// help. Pinned to cobra's own parse of every flag of both verbs
	// (cmd/observer TestSandboxVerbsGuardHelpMatchesCobra).
	{
		path: []string{"sandbox", "run"}, desc: "runs a command, which may be an agent, in a fresh SandHold box on your account",
		flags: &cliFlags{
			value: setOf("--template", "--isolation", "--allow", "--timeout"), boolean: setOf("--open-network", "--keep"),
			stopsAtOperand: true,
		},
	},
	{
		path: []string{"sandbox", "shell"}, desc: "opens an interactive terminal in a fresh SandHold box on your account",
		flags: &cliFlags{
			value:   setOf("--shell", "--template", "--isolation", "--allow", "--timeout"),
			boolean: setOf("--open-network", "--keep"),
		},
	},
	// `security assess box` (the box assessment) copies a project into a box on a
	// remote sandbox the person connected and scans it there: no agent runs, but it
	// spends box minutes and sends the project's files to a hosted provider, so an
	// agent's shell is asked about it like any launch (the dashboard route is held
	// the same way). Printing the plan (--plan) starts nothing, read the way
	// pflag reads it through box's own flags (assessBoxFlags): `--sandbox
	// --plan` names the sandbox --plan and runs, and so does `--review-model
	// --plan`. The person's ticks (--consent, --run-confirm, --dast-accept,
	// --review-confirm) are R-165's rows, not this one, and so are its
	// subcommands' writes (`box profiles --create`, `box install-nuclei`),
	// which copy nothing and start no box (boxAssessSubcommands). Its help is
	// read through its own flags (SEC-S3/SEC-S4): `box --project --help` runs
	// the box with the project "--help". The command is the security
	// assessments module's (cmd/observer/security_assess_*); this row only
	// declares its flags.
	{
		path: boxAssessPath, desc: "copies a project into a box on a remote sandbox and scans it there",
		when: func(rest []string, f cliFlags) bool {
			if plan, parsed := flagThrough(rest, f, "--plan", ""); parsed && plan {
				return false
			}
			ops := cliOperands(rest, f)
			return len(ops) == 0 || !slices.Contains(boxAssessSubcommands, ops[0])
		},
		flags: &assessBoxFlags,
	},
	// `sandbox restore` restarts a checkpointed agent run; it is R-165's
	// already (the readopt rows, lane GATES-SBX), which denies it under
	// enforce, so it is not repeated here.
	// `security assess fix` (T10b) is the CLI form of POST
	// /api/security/assessments/fix: it starts a write-capable agent in the
	// project's live folder on one assessment item. Its sibling `fix-plan` only
	// prints the task (a GET), and starts nothing. Its help is read through
	// its own flags (A5; the dashVerb flags of cmd/observer
	// dashverbs_secguard.go): `fix ... --tool --help` launches.
	{
		path: []string{"security", "assess", "fix"}, desc: "starts an agent that edits the project on one security assessment item",
		flags: dashVerbFlags(false, []string{"--item", "--model", "--prompt-sha256", "--tool"}, "--sandbox", "--yes"),
	},
}

// boxAssessPath is `observer security assess box`, the box assessment.
var boxAssessPath = []string{"security", "assess", "box"}

// assessBoxFlags are `security assess box`'s own flags (cmd/observer
// newSecurityAssessBoxCmd; --config and --project are observerValueFlags;
// --step is --steps, through pflag's normalize func), one set for its R-168
// row and its R-165 tick rows, so its help and its ticks are read the way
// pflag parses its line (helpThrough, cliReadsMatch): a flag that takes a
// value takes the next word as it, even a help flag or a tick (round 9 S5:
// `--steps --config --consent` gives --steps the word --config and the
// consent). Pinned to cobra by cmd/observer TestGuardVerbRowsHelpMatchesCobra
// and TestGuardNarrowedRowsMatchCobra.
var assessBoxFlags = cliFlags{
	value: setOf("--subdir", "--sandbox", "--steps", "--step", "--repo", "--commit", "--test-command",
		"--app-start", "--app-port", "--app-path", "--review-model", "--timeout"),
	boolean: setOf("--plan", "--wait", "--json", "--consent", "--run-confirm", "--dast-accept", "--review-confirm", "--no-extra-hosts"),
}

// boxAssessSubcommands are `security assess box`'s subcommands: profiles
// prints, or with --create makes, the box's sandbox profiles, and
// install-nuclei installs the app scan's scanner. Neither copies a project
// or starts a box; their writes are R-165 rows. The R-168 row reads the
// first operand box's own flags leave (cliOperands) on each way cobra
// reaches box (launchRowReached); the R-165 tick rows leave a line that
// descends into one to it (cliReadsMatch's subs).
var boxAssessSubcommands = []string{"profiles", "install-nuclei"}

// launcherValueFlags are the value flags every per-tool launcher verb reads
// itself (cmd/observer splitLauncherArgs): the handoff flags and --config.
var launcherValueFlags = []string{"--config", "--carry", "--continue-from", "--from-message", "--from-time"}

// launcherVerbValueFlags are each launcher verb's further value flags, by
// verb (Config.LaunchVerbs): the binary path, --resume, and --proxy or
// --proxy-url where the verb takes a proxy address (goose's and grok's
// --proxy is a boolean), and hermes's and copilot-cli's others. A flag a
// verb does not declare is the wrapped tool's: `observer claude --model
// --help` passes --model to claude and prints help, while `observer claude
// --proxy --help` launches claude with the proxy "--help" (round 8 finding
// G). A verb's aliases read its entry (Config.LaunchVerbAliases). A verb
// without an entry is never help (deny-biased). cmd/observer
// TestLauncherVerbsGuardHelpMatchesSplit pins every registry verb's entry
// to its command's own flags and argv split.
var launcherVerbValueFlags = map[string][]string{
	"aider":            {"--aider-path"},
	"antigravity-cli":  {"--agy-path", "--resume"},
	"claude":           {"--claude-path", "--proxy", "--resume"},
	"cline-cli":        {"--cline-path", "--proxy", "--resume"},
	"codex":            {"--codex-path", "--proxy", "--resume"},
	"command-code":     {"--commandcode-path", "--resume"},
	"copilot-cli":      {"--copilot-path", "--model", "--proxy", "--resume"},
	"crush":            {"--crush-path"},
	"cursor":           {"--cursor-agent-path", "--resume"},
	"devin":            {"--devin-path", "--resume"},
	"droid":            {"--droid-path", "--resume"},
	"freebuff":         {"--freebuff-path", "--resume"},
	"gemini":           {"--gemini-path", "--proxy", "--resume"},
	"goose":            {"--goose-path", "--resume"},
	"grok":             {"--grok-path", "--resume"},
	"hermes":           {"--hermes-path", "--key-env", "--proxy-url", "--resume", "--upstream"},
	"junie":            {"--junie-path"},
	"kilo":             {"--kilo-path", "--resume"},
	"kimi":             {"--kimi-path", "--resume"},
	"kiro":             {"--kiro-cli-path", "--resume"},
	"muse":             {"--muse-path", "--resume"},
	"open-interpreter": {"--interpreter-path", "--resume"},
	"openclaw":         {"--openclaw-path", "--proxy"},
	"opencode":         {"--opencode-path", "--proxy", "--resume"},
	"pi":               {"--pi-path", "--proxy-url", "--resume"},
	"pool":             {"--pool-path"},
	"prime-agent":      {"--prime-agent-path", "--proxy-url", "--resume"},
	"qoder":            {"--qoder-path", "--resume"},
	"qwen":             {"--qwen-path", "--resume"},
	"vibe":             {"--vibe-path", "--resume"},
	"zcode":            {"--zcode-path", "--resume"},
}

// launcherVerbFlags returns launcher verb v's flags for helpThrough (an
// alias's, its verb's: aliases is Config.LaunchVerbAliases, the integration
// registry's, so no second list is kept here; round 9 N2), false when the
// verb has no entry in launcherVerbValueFlags. An alias reads its verb's
// flags; main's sandboxed launch is read only after a verb's own name,
// since main finds the verb with integration.ToolForLaunchSubcommand, which
// knows no alias (launchHelpOnly). cmd/observer
// TestLauncherVerbsGuardHelpMatchesSplit pins both to the CLI, and
// internal/guard TestLaunchVerbsForPolicyMatchRegistry the aliases the
// guard gives to the registry.
func launcherVerbFlags(aliases map[string]string, v string) (cliFlags, bool) {
	if verb, ok := aliases[v]; ok {
		v = verb
	}
	own, ok := launcherVerbValueFlags[v]
	if !ok {
		return cliFlags{}, false
	}
	return cliFlags{value: setOf(append(slices.Clone(launcherValueFlags), own...)...), passthrough: true}, true
}

// sessionLaunchRoute matches the dashboard's per-session launch routes: a
// handoff launch (/api/session/<id>/launch) and a resume
// (/api/session/<id>/resume).
var sessionLaunchRoute = regexp.MustCompile(`^/api/session/[^/]+/(?:launch|resume)$`)

// pendingConfirmRoute matches a held launch's confirm route
// (/api/terminal/pending/<id>/confirm).
var pendingConfirmRoute = regexp.MustCompile(`^/api/terminal/pending/[^/]+/confirm$`)

// agentLaunchRoutes are the loopback dashboard routes whose write starts an
// agent or a harness, one row per route (TestAgentLaunchRuleR168). Their
// completeness against the dashboard's registered routes is pinned in
// internal/intelligence/dashboard (TestEveryLaunchRouteIsHeldAndAsked).
var agentLaunchRoutes = []struct {
	match func(path string) bool
	// body, when set, narrows the row to a request whose body starts
	// something (an unreadable body counts).
	body func(cmd *Command) bool
	desc string
}{
	{match: func(p string) bool { return p == "/api/terminal/launch" }, desc: "the dashboard's New Terminal launch route"},
	{match: func(p string) bool { return p == "/api/arena/runs" }, desc: "the Agent Arena run route, which starts one agent per candidate"},
	{match: sessionLaunchRoute.MatchString, desc: "the dashboard's session continue and resume routes"},
	{match: func(p string) bool { return p == "/api/tools/launch" }, desc: "the Tools card's launch route, which opens a terminal window running the agent"},
	{match: func(p string) bool { return p == "/api/security/fix/launch" }, desc: "the Code security page's Fix with an agent route, which starts an agent on findings"},
	{match: func(p string) bool { return p == "/api/setup/agent/launch" }, desc: "the Settings page's Set up with my agent route, which starts an agent on a setup task"},
	{match: func(p string) bool { return p == "/api/security/assessments/launch" }, desc: "the Code security page's Security assessments route, which starts an agent on an assessment of a project, or a box assessment of it on a remote sandbox"},
	{match: func(p string) bool { return p == "/api/security/assessments/fix" }, desc: "the Code security page's fix route for a security assessment item, which starts an agent that edits the project"},
	{match: func(p string) bool { return p == "/api/security/assessments/replay" }, desc: "the Code security page's replay route for a security assessment finding, which starts a clean copy of the app in a box and sends the finding's stored requests (no agent runs, and a person confirms it)"},
	{match: func(p string) bool { return p == "/api/security/assessments/due/reminder" }, desc: "the Code security page's Due reminder route, which hides or turns off the reminder to repeat a pen test for a project (it starts nothing, and a person confirms it)"},
	{match: func(p string) bool { return p == "/api/security/assessments/second-pass" }, desc: "the Code security page's Run a second pass route, which types a follow-up task into a penetration test run's own agent terminal and spends model use (no new agent starts, and a person confirms it; R-165 also reads this route and is the stricter row in enforce mode)"},
	{match: func(p string) bool { return p == "/api/security/upgrade/run" }, desc: "the Code security page's Try this upgrade route, which runs a project's own install, build and test commands in a sandbox copy"},
	{match: func(p string) bool { return p == "/api/security/upgrade/lookup" }, desc: "the Code security page's Try this upgrade lookup route, which reads the package registry in a sandbox for what to upgrade"},
	{match: pendingConfirmRoute.MatchString, desc: "the held launches' confirm route, which starts the held launch"},
	{
		match: func(p string) bool { return p == "/api/benchmarks/run" }, desc: "the Benchmarks spend run, which drives agent harnesses",
		body: func(cmd *Command) bool { return bodyMemberLowers(cmd, "confirm_spend", jsonTrueOrOdd) },
	},
}

// launchVerb reports whether word is a per-tool launcher verb of the
// integration registry (cfg.LaunchVerbs).
func launchVerb(cfg *Config, word string) bool {
	if cfg == nil {
		return false
	}
	for _, v := range cfg.LaunchVerbs {
		if v == word {
			return true
		}
	}
	return false
}

// matchAgentLaunchCLI is the R-168 CLI matcher: a row of agentLaunchCommands
// or a launcher verb (the binary, or a package runner starting the Observer
// package; the deprecated `observer observer ...` alias group included),
// unless it only prints help.
func matchAgentLaunchCLI(ctx *MatchContext, cmd *Command) (bool, string) {
	var cfg *Config
	if ctx != nil {
		cfg = ctx.Cfg
	}
	args, ok := observerArgsWith(cmd, func(w string) bool { return launchVerb(cfg, w) })
	if !ok {
		return false, ""
	}
	words := cliWords(args)
	if len(words) > 0 && words[0] == "observer" {
		words = words[1:] // the deprecated alias group repeats every verb
	}
	if launchHelpOnly(cfg, args) {
		return false, ""
	}
	if len(words) > 0 && launchVerb(cfg, words[0]) {
		return true, "observer " + words[0] + " launches an agent"
	}
	for _, c := range agentLaunchCommands {
		if !wordsHavePrefix(words, c.path) || !launchRowReached(args, c) {
			continue
		}
		detail := "observer " + strings.Join(c.path, " ")
		if len(words) > len(c.path) {
			detail += " " + clampDetail(words[len(c.path)])
		}
		return true, detail + " (" + c.desc + ")"
	}
	// A flag the table does not know, before or between the subcommand
	// words, may take the next word as its value the way cobra finds a
	// subcommand (fold audit FX5-A1): `observer sandbox org-shell --tool
	// codex resume run-1` runs resume. The prefix match above reads codex
	// as a subcommand word and misses it, so every row and launcher verb is
	// matched again on every way cobra could reach it. This only adds asks.
	if cfg != nil {
		for _, v := range cfg.LaunchVerbs {
			if cobraReachesPath(args, []string{v}) {
				return true, "observer " + v + " launches an agent"
			}
		}
	}
	for _, c := range agentLaunchCommands {
		if launchRowReached(args, c) {
			return true, "observer " + strings.Join(c.path, " ") + " (" + c.desc + ")"
		}
	}
	return false, ""
}

// launchRowReached reports whether cobra could resolve args to row c's
// path (cobraReadings) with its when func, if any, holding on the arguments
// one of those ways leaves the command to parse, read through the row's
// flags (a flag that a path word follows takes the argument after the path
// word as its value; round 7 finding F). More ways than maxCobraReadings
// match (deny-biased).
func launchRowReached(args []string, c agentLaunchCommand) bool {
	rests, complete := cobraReadings(args, c.path)
	if len(rests) == 0 && complete {
		return false
	}
	if !complete || c.when == nil {
		return true
	}
	var f cliFlags
	if c.flags != nil {
		f = *c.flags
	}
	for _, r := range rests {
		if c.when(r, f) {
			return true
		}
	}
	return false
}

// cobraReachesPath reports whether cobra v1.10.2 could resolve args to the
// subcommand path (or to the deprecated `observer` alias group followed by
// it): cobraReadings finds a way, or more ways than it returns (deny-biased).
func cobraReachesPath(args []string, path []string) bool {
	rests, complete := cobraReadings(args, path)
	return len(rests) > 0 || !complete
}

// maxCobraReadings caps the ways cobraReadings returns; a line with more is
// read deny-biased by every caller (not help only, and the row matches).
const maxCobraReadings = 64

// maxCobraReachWork caps the arguments cobraReadings reads for one line and
// path, over every level of every way: a line that needs more (tens of
// thousands of flags before the path's words, each read both ways at each
// level) is read as reaching the path in more ways than are returned
// (complete false, deny-biased), so a crafted line cannot make the guard
// slow.
const maxCobraReachWork = 1 << 16

// cobraReadings returns the ways cobra v1.10.2 could resolve args to the
// subcommand path, or to the deprecated `observer` alias group followed by
// it. Find reads the line once per level, each time with that level's
// flags: it takes the first subcommand word (stripFlags) and, if it names a
// subcommand, takes that word out (argsMinusFirstX) and reads what is left
// again from its start with the subcommand's flags. A flag a level does not
// know takes the next argument as its value there unless it is a boolean
// at that level, and which it is is not known here, so each such flag is
// read both ways at each level independently (cobraFirstWords): a path word
// may sit before its parent (`observer --json confirm terminals pend-1`
// runs terminals confirm: --json takes confirm at the root, where it is not
// a flag, and is a boolean at terminals, where confirm is then the first
// word; round 8 finding H, open since OSH-141). Each way is the arguments
// the found command's flag parser then reads: args with the path's words
// taken out, so a flag that a path word follows takes the argument after
// it (`observer sandbox --yes --config use --dry-run`: use's --config takes
// --dry-run and use runs). complete is false when there are more than
// maxCobraReadings ways, or when reading them takes more than
// maxCobraReachWork arguments; the ways returned are then a part of them.
func cobraReadings(args, path []string) (rests [][]string, complete bool) {
	work := maxCobraReachWork
	for _, p := range [][]string{path, append([]string{"observer"}, path...)} {
		ps, ok := cobraPositions(args, p, maxCobraReadings-len(rests), &work)
		for _, pos := range ps {
			rests = append(rests, withoutPositions(args, pos))
		}
		if !ok {
			return rests, false
		}
	}
	return rests, true
}

// cobraPositions returns the distinct sets of argument positions cobra
// could take path's words from, one level at a time (cobraFirstWords), at
// most limit; ok is false when there are more, or when work runs out.
func cobraPositions(args, path []string, limit int, work *int) (out [][]int, ok bool) {
	if len(path) == 0 {
		return nil, true
	}
	for _, w := range path {
		if !slices.ContainsFunc(args, func(a string) bool { return a == w || cobraKind(a) == cobraWild }) {
			return nil, true // a path word the line does not hold
		}
	}
	ok = true
	seen := map[string]bool{}
	var walk func(j int, taken []int)
	walk = func(j int, taken []int) {
		if j == len(path) {
			key := ""
			for _, p := range taken {
				key += strconv.Itoa(p) + ","
			}
			if seen[key] {
				return
			}
			seen[key] = true
			if len(out) == limit {
				ok = false
				return
			}
			out = append(out, slices.Clone(taken))
			return
		}
		firsts, done := cobraFirstWords(args, taken, path[j], cobraKnownLevels[strings.Join(path[:j], " ")], work)
		if !done {
			ok = false
			return
		}
		for _, k := range firsts {
			next := slices.Insert(slices.Clone(taken), sortedIndex(taken, k), k)
			if walk(j+1, next); !ok {
				return
			}
		}
	}
	walk(0, nil)
	return out, ok
}

// withoutPositions returns args without the arguments at pos (ascending).
func withoutPositions(args []string, pos []int) []string {
	out := make([]string, 0, len(args)-len(pos))
	k := 0
	for i, a := range args {
		if k < len(pos) && pos[k] == i {
			k++
			continue
		}
		out = append(out, a)
	}
	return out
}

// sortedIndex returns where k goes in the ascending list s.
func sortedIndex(s []int, k int) int {
	i, _ := slices.BinarySearch(s, k)
	return i
}

// cobraArg is how cobra's stripFlags reads one argument at a level whose
// flags are not known here.
type cobraArg uint8

const (
	// cobraWord is a bare word: a subcommand word.
	cobraWord cobraArg = iota
	// cobraEnd is "--": nothing after it is a subcommand word.
	cobraEnd
	// cobraAlone is read alone: "" and "-", a flag with "=", a single-dash
	// group, or a boolean every level knows (observerRootFlags).
	cobraAlone
	// cobraValue takes the next argument as its value (observerValueFlags).
	cobraValue
	// cobraEither is a `--name` or two-letter `-x` with no "=": a boolean
	// at that level takes no value, any other flag (one the level does not
	// know included) takes the next argument.
	cobraEither
	// cobraWild is a word the shell may expand into another word, several
	// or none (cobraWildWord): it may be the subcommand word of the level,
	// whichever that is, a flag, or nothing (review P3, v1.49.2 lane GUARD
	// round 3, deny-biased).
	cobraWild
)

// cobraWildWord reports an argument the guard cannot read as one literal
// word: "" (what the lexer leaves of a command substitution, `observer
// cloud $(echo delete-account)`, and an empty word cobra skips), or a word
// with a parameter, arithmetic or command expansion ($, a backtick; `$V`,
// `delete-account${IFS}--yes`), a cmd.exe variable (%), a glob (*, ?, [:
// `delete-accoun?` names the file of that name the line made) or a brace
// list ({: `{delete-account,}`). A literal $ or % quoted in such a word
// reads the same; the guard only denies more for it.
func cobraWildWord(a string) bool {
	return a == "" || strings.ContainsAny(a, "$`%*?[{")
}

// cobraKind classifies a for cobraFirstWords.
func cobraKind(a string) cobraArg {
	switch {
	case a == "--":
		return cobraEnd
	case a == "-":
		return cobraAlone // cobra reads it as neither a word nor a flag
	case !strings.HasPrefix(a, "-") && cobraWildWord(a):
		return cobraWild
	case !strings.HasPrefix(a, "-"):
		return cobraWord
	case strings.Contains(a, "="):
		return cobraAlone
	case observerValueFlags[a]:
		return cobraValue
	case observerRootFlags.boolean[a]:
		return cobraAlone // the root's persistent booleans, known at every level
	case strings.HasPrefix(a, "--") || len(a) == 2:
		return cobraEither
	default:
		return cobraAlone // a single-dash group such as -abc takes none
	}
}

// cobraKnownLevels are the levels of cobra's Find whose flag set, as Find
// reads it, is known here, keyed by the level's subcommand path ("" is the
// root; v1.49.2 lane GUARD, D2-2). At such a level a flag of cobraEither is
// read the one way cobra's stripFlags reads it: a boolean the level declares
// takes no value, and any other flag takes the next argument (stripFlags
// gives one to a flag the level does not know, and the help flag is not
// declared until after Find). Elsewhere it is read both ways (deny-biased).
// The root declares only observerRootFlags at Find (its persistent
// --no-crossmount); `security scan`'s level is its own flags and the ones it
// inherits (securityScanLevel), so in `security scan --artifacts image driver`
// --artifacts takes image and the line scans the directory driver.
// cmd/observer TestGuardKnownLevelsMatchCobra pins each entry to the
// command's flag set as Find reads it.
var cobraKnownLevels = map[string]*cliFlags{
	"":              &observerRootFlags,
	"security scan": &securityScanLevel,
}

// CobraKnownLevels returns the levels cobraKnownLevels declares, each with
// its boolean and value flags sorted, for cmd/observer's pin.
func CobraKnownLevels() map[string][2][]string {
	out := make(map[string][2][]string, len(cobraKnownLevels))
	for k, f := range cobraKnownLevels {
		out[k] = [2][]string{slices.Sorted(maps.Keys(f.boolean)), slices.Sorted(maps.Keys(f.value))}
	}
	return out
}

// cobraKindAt is cobraKind at a level whose flags may be known
// (cobraKnownLevels): there a flag of cobraEither is a boolean the level
// declares (read alone) or takes the next argument.
func cobraKindAt(a string, level *cliFlags) cobraArg {
	k := cobraKind(a)
	if k != cobraEither || level == nil {
		return k
	}
	if level.boolean[a] {
		return cobraAlone
	}
	return cobraValue
}

// cobraFirstWords returns the positions at which one level of cobra's Find
// could take w as its first subcommand word: args without the positions in
// taken (the path's words earlier levels took out, ascending) read from
// their start, each flag of cobraEither read both ways unless the level's
// flags are known (level, from cobraKnownLevels; nil when not), every bare
// word before the found one taken as a flag's value. It reads one argument
// per unit of work; done is false when work runs out.
func cobraFirstWords(args []string, taken []int, w string, level *cliFlags, work *int) (out []int, done bool) {
	next := func(i int) int {
		for i++; slices.Contains(taken, i); i++ {
		}
		return i
	}
	// here and after: whether the argument at i, and the one after it, can
	// be where a reading of the level stands.
	here, after := true, false
	for i := next(-1); i < len(args) && (here || after); i = next(i) {
		if *work--; *work < 0 {
			return nil, false
		}
		at := here
		here, after = after, false
		if !at {
			continue
		}
		switch cobraKindAt(args[i], level) {
		case cobraWord:
			if args[i] == w {
				out = append(out, i)
			}
		case cobraWild:
			out = append(out, i)
			here, after = true, true
		case cobraAlone:
			here = true
		case cobraValue:
			after = true
		case cobraEither:
			here, after = true, true
		case cobraEnd:
		}
	}
	return out, true
}

// launchHelpOnly reports whether args ask an R-168 command for help only:
// every row and launcher verb args reach (cobraReadings) is read through
// its own flags (helpThrough), and each must read as help. A line that
// reaches none is not help (no row matches it either), and neither is one
// that reaches a launcher verb without declared flags, or one main reads
// before cobra as a sandboxed launch of the verb (the verb's own name
// first, not an alias, then launcherSandboxed: the launcher's help then
// runs in a box main builds for it). Help is never read
// on the whole line: that reading (helpOnly, removed in round 8) skipped
// only observerValueFlags' values, so `launch --model --help --model sonnet
// codex` read as help while --model took --help and codex launched
// (finding G).
func launchHelpOnly(cfg *Config, args []string) bool {
	reached := false
	for _, c := range agentLaunchCommands {
		if !cobraReachesPath(args, c.path) {
			continue
		}
		if c.flags == nil || !helpThrough(args, c.path, *c.flags) {
			return false
		}
		reached = true
	}
	if cfg != nil {
		for _, v := range cfg.LaunchVerbs {
			if !cobraReachesPath(args, []string{v}) {
				continue
			}
			f, ok := launcherVerbFlags(cfg.LaunchVerbAliases, v)
			if !ok || !helpThrough(args, []string{v}, f) || args[0] == v && cfg.LaunchVerbAliases[v] == "" && launcherSandboxed(args[1:]) {
				return false
			}
			reached = true
		}
	}
	return reached
}

// helpThrough reports whether args ask the command at path for help only,
// read the way cobra and the command parse its line: on every way cobra
// could resolve args to path (cobraReadings: the path's words taken out
// where cobra takes them), the arguments the command then parses set its
// help flag (flagsHelp). Deny-biased: a line that cannot reach path, or
// that reaches it in more ways than maxCobraReadings, is not help.
func helpThrough(args, path []string, f cliFlags) bool {
	rests, complete := cobraReadings(args, path)
	if !complete || len(rests) == 0 {
		return false
	}
	for _, r := range rests {
		if !flagsHelp(r, f) {
			return false
		}
	}
	return true
}

// flagsHelp reports whether the command whose own flags are f, reading
// rest (its line with the subcommand path taken out), sets its help flag:
// -h and --help are one flag, the last setting winning. A command that
// reads its own line (f.passthrough) is read by passthroughHelp, any other
// by flagThrough, pflag's reading. Deny-biased: a line the command refuses
// is not help.
func flagsHelp(rest []string, f cliFlags) bool {
	if f.passthrough {
		return passthroughHelp(rest, f)
	}
	help, parsed := flagThrough(rest, f, "--help", "h")
	return parsed && help
}

// flagThrough returns the value pflag leaves the flag long (with the
// one-letter shorthand short, "" for none) when it parses rest with the
// command's own flags f, the root's inherited ones (observerRootFlags) and
// observerValueFlags; the help flag (--help, -h) is a boolean of every
// command. parsed is false when pflag refuses the line. It is pflagRead's
// reading of one flag.
func flagThrough(rest []string, f cliFlags, long, short string) (set, parsed bool) {
	set, _, parsed = pflagRead(rest, f, long, short)
	return set, parsed
}

// pflagRead reads rest the way pflag parses a command's line with the
// command's own flags f, the root's inherited ones (observerRootFlags) and
// observerValueFlags, the help flag (--help, -h) a boolean of every
// command. It returns whether the flag long (shorthand short, "" for none)
// is left set (a boolean true, the last setting winning; a flag that takes
// a value given at all), and the operands. Flags are read in order until
// "--" (and, when f.stopsAtOperand, until the first operand: the words
// from there on are the command's it runs, and operands). A flag that takes
// a value with no "=" takes the next argument as it, even one that starts
// with a dash (`--page --help` opens the page "--help"; `iac install
// --engine --plan` names the engine "--plan" and installs, round 9 finding
// J). A single-dash group is read one letter at a time, as pflag's
// parseSingleShortArg reads it (shortGroupBool: `-hh=false` is help off,
// `-yh` help on). parsed is false on a flag the command does not declare,
// or a flag that takes a value with nothing after it, on which pflag
// refuses the line.
func pflagRead(rest []string, f cliFlags, long, short string) (set bool, operands []string, parsed bool) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			return set, append(operands, rest[i+1:]...), true
		}
		if len(a) < 2 || a[0] != '-' {
			if f.stopsAtOperand {
				return set, append(operands, rest[i:]...), true // the command it runs
			}
			operands = append(operands, a)
			continue // interspersed flags go on after it
		}
		if a[1] != '-' {
			var ok bool
			if set, i, ok = shortGroupBool(rest, i, f, short, set); !ok {
				return false, nil, false
			}
			continue
		}
		name, val, hasVal := strings.Cut(a, "=")
		takesValue := observerValueFlags[name] || f.value[name] || observerRootFlags.value[name]
		switch {
		case name == long && takesValue:
			set = true
		case name == long:
			set = boolFlagValue(hasVal, val)
		case name == "--help" || f.boolean[name] || observerRootFlags.boolean[name]:
		case takesValue:
		default:
			return false, nil, false // a flag the command does not declare
		}
		if takesValue && !hasVal {
			if i+1 >= len(rest) {
				return false, nil, false // pflag: flag needs an argument
			}
			i++ // its value, whatever it is
		}
	}
	return set, operands, true
}

// boolFlagValue is the value pflag gives a boolean flag: true with no "=",
// else its value read by strconv.ParseBool, anything ParseBool refuses
// (pflag refuses the line) read as false.
func boolFlagValue(hasVal bool, val string) bool {
	if !hasVal {
		return true
	}
	b, err := strconv.ParseBool(val)
	return err == nil && b
}

// shortGroupBool reads the single-dash argument rest[i] (`-h`, `-y`, `-yh`,
// `-hh=false`) the way pflag's parseSingleShortArg reads it, one letter at
// a time: a letter followed by "=" and more ends the group, the rest being
// its value; a boolean with no "=" (help's h, the read flag's short, or a
// shorthand in f.boolean) is set true and the walk goes on; a flag that
// takes a value (a shorthand in f.value; given, it is set when it is the
// read flag) takes the rest of the group, or the next argument when it
// ends the group (with none, pflag refuses the line); any other letter is
// a flag the command does not declare (pflag refuses the line), so ok is
// false. It
// returns the read flag's setting as the group leaves it and the position
// of the last argument read.
func shortGroupBool(rest []string, i int, f cliFlags, short string, set bool) (_ bool, _ int, ok bool) {
	s := rest[i][1:]
	for s != "" {
		c := s[:1]
		withVal := len(s) > 2 && s[1] == '='
		takesValue := f.value["-"+c] || observerRootFlags.value["-"+c]
		switch {
		case takesValue:
			if c == short {
				set = true
			}
			if len(s) == 1 {
				if i+1 >= len(rest) {
					return set, i, false // pflag: flag needs an argument
				}
				i++ // '-f arg'
			}
			return set, i, true // '-f=arg' and '-farg' end the group
		case c == "h" || c == short || f.boolean["-"+c] || observerRootFlags.boolean["-"+c]:
			if withVal {
				if c == short {
					set = boolFlagValue(true, s[2:])
				}
				return set, i, true
			}
			if c == short {
				set = true
			}
			s = s[1:]
		default:
			return set, i, false
		}
	}
	return set, i, true
}

// passthroughHelp reports whether a command that reads its own line
// (f.passthrough: cmd/observer splitLauncherArgs, the launcher verbs) shows
// its help for rest: only its own flags are read, each by its whole
// spelling up to "=", until "--"; a flag in f.value with no "=" takes the
// next argument; -h and --help set the help flag, the last setting winning;
// any other flag, a single-dash group included, is the wrapped tool's and
// takes no value. Deny-biased: a line the command refuses (a value flag
// with nothing after it, a help value strconv.ParseBool refuses) is not
// help. (A sandboxed launch, read before cobra, is launchHelpOnly's:
// launcherSandboxed.)
func passthroughHelp(rest []string, f cliFlags) bool {
	help := false
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			break
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		name, val, hasVal := strings.Cut(a, "=")
		switch {
		case name == "--help" || name == "-h":
			if !hasVal {
				help = true
				continue
			}
			b, err := strconv.ParseBool(val)
			if err != nil {
				return false
			}
			help = b
		case f.value[name] && !hasVal:
			if i+1 >= len(rest) {
				return false
			}
			i++ // its value, whatever it is
		}
	}
	return help
}

// launcherSandboxFlag is the flag cmd/observer main.go reads before cobra
// when a launcher verb is the first argument (terminal_sandbox_cli.go
// parseSandboxCLI): `observer <tool> --observer-sandbox <profile>` builds
// a sandbox and runs the launcher inside it, the launcher's own help
// included, so such a line is never help (launchHelpOnly). With anything
// before the verb, cobra runs the verb and the flag is the tool's.
const launcherSandboxFlag = "--observer-sandbox"

// launcherSandboxed reports whether rest, the arguments after the verb,
// ask for that sandboxed launch: before "--", --observer-sandbox=<profile>
// with a profile, or --observer-sandbox with a next argument that is not
// empty and does not start with "-" (the one parseSandboxCLI takes as the
// profile). It reads every argument, whatever flag it might be the value
// of, as parseSandboxCLI does.
func launcherSandboxed(rest []string) bool {
	for i, a := range rest {
		switch {
		case a == "--":
			return false
		case strings.HasPrefix(a, launcherSandboxFlag+"=") && len(a) > len(launcherSandboxFlag+"="):
			return true
		case a == launcherSandboxFlag && i+1 < len(rest) && rest[i+1] != "" && rest[i+1][0] != '-':
			return true
		}
	}
	return false
}

// matchAgentLaunchHTTP is the R-168 route matcher: an HTTP client writing
// to a loopback launch route.
func matchAgentLaunchHTTP(_ *MatchContext, cmd *Command) (bool, string) {
	return matchHTTPViews(cmd, matchAgentLaunchHTTPCmd)
}

// matchAgentLaunchHTTPCmd is matchAgentLaunchHTTP for one HTTP client unit.
func matchAgentLaunchHTTPCmd(cmd *Command) (bool, string) {
	method, paths := loopbackWritePaths(cmd)
	for _, p := range paths {
		for _, r := range agentLaunchRoutes {
			if r.match(p) && (r.body == nil || r.body(cmd)) {
				return true, method + " " + p + " (" + r.desc + ")"
			}
		}
	}
	return false, ""
}

// agentLaunchRuleID is R-168's public id.
const agentLaunchRuleID = "R-168"

// AsksEveryUse reports whether no grant may cover rule id: neither a local
// approval nor an org grant, so its ask is put to a human on every use
// (R-168, lane cli-2). Widening this set is a deliberate edit.
func AsksEveryUse(id string) bool { return id == agentLaunchRuleID }

// agentLaunchRules returns the R-168 rows (appended to the boundary table).
func agentLaunchRules() []Rule {
	shell := []EventKind{KindShellExec}
	advice := "The developer decides each launch an agent starts. Ask the developer to start the run themselves (" + onlyWithDashboard("the dashboard's New Terminal or ") + "`observer launch` in their own terminal), or wait for them to answer this prompt; no standing approval covers it."
	return []Rule{
		{
			ID: agentLaunchRuleID, Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchAgentLaunchCLI,
			Observe: DecisionAsk, Enforce: DecisionAsk,
			Doc:    "agent launching another agent (observer launch or a launcher verb)",
			Advice: advice,
		},
		{
			ID: agentLaunchRuleID, Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchAgentLaunchHTTP,
			Observe: DecisionAsk, Enforce: DecisionAsk,
			Doc:    "agent calling the local dashboard's launch routes",
			Advice: advice,
		},
	}
}
