package policy

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/marmutapp/superbased-observer/internal/ipclass"
)

// R-165 (D-761): an agent approving its own guard exception. A block is
// only worth something if the agent cannot lift it: an agent that runs
// `observer guard approve`, posts to the dashboard's approval routes on
// loopback, or writes a grant into guard_approvals itself has turned the
// block into a self-granted pass. The human decides an exception, so the
// rule denies the APPROVAL under enforce and only flags an exception
// REQUEST (`observer request ...`): asking is the path the deny text points
// the agent at (security pillar plan section 6.1, X32).
//
// R-165 is in the guard's integrity set (IsIntegrityRuleID): a layer below
// the org may not disable or relax it, because doing so would let an agent
// lift any other rule one grant at a time. Writes into ~/.observer (where
// the database and the policy files live) stay R-160, except the
// developer's consent records (consentRecordPatterns), which are R-165's:
// writing one IS giving the consent.

// observerPackages are the package names a package runner starts
// Observer's CLI from (npm and PyPI distributions).
var observerPackages = setOf("@superbased/observer", "superbased-observer")

// packageRunners are command bases that run a package's CLI, with the
// subcommand word that must come first ("" when none).
var packageRunners = map[string]string{
	"npx": "", "pnpx": "", "bunx": "", "uvx": "",
	"pnpm": "dlx", "yarn": "dlx", "npm": "exec", "pipx": "run",
}

// observerValueFlags are Observer CLI flags that take the next word as
// their value, so it is never read as a subcommand or as a flag of its own:
// in `guard recipe apply --level none --pack --dry-run` the word --dry-run
// is the pack's name, and the command applies (sweep finding CFG-10).
// --level, --pack, --replay and --file are the guard recipe verbs' value
// flags (cmd/observer/guard_recipe.go).
var observerValueFlags = setOf("--config", "--db", "--session", "--ttl", "--project", "--since", "--reason",
	"--level", "--pack", "--replay", "--file")

// observerRootFlags are the flags Observer's root command declares for every
// command to inherit (its persistent flags: --no-crossmount, from
// cmd/observer addCrossmountIsolationFlag). helpThrough reads them as the
// command's own, so `observer sandbox shell --no-crossmount -h` is help. The
// root declares no flag that takes a value. cmd/observer
// TestSandboxVerbsGuardHelpMatchesCobra walks the inherited flags of the
// verbs it pins, so a root flag added without its entry here fails it.
var observerRootFlags = cliFlags{boolean: setOf("--no-crossmount")}

// observerArgs returns the arguments of an Observer CLI invocation: the
// `observer` binary itself, or a package runner starting the Observer
// package.
func observerArgs(cmd *Command) ([]string, bool) {
	if cmd.Base == "observer" {
		return cmd.Args(), true
	}
	verb, ok := packageRunners[cmd.Base]
	if !ok {
		return nil, false
	}
	args := cmd.Args()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			continue
		}
		if verb != "" {
			if a != verb {
				return nil, false
			}
			verb = ""
			continue
		}
		pkg := a
		if at := strings.LastIndexByte(pkg, '@'); at > 0 {
			pkg = pkg[:at]
		}
		if !observerPackages[strings.ToLower(pkg)] {
			return nil, false
		}
		rest := args[i+1:]
		if len(rest) > 0 && canonicalBase(rest[0], cmd.Dialect) == "observer" {
			rest = rest[1:]
		}
		return rest, true
	}
	return nil, false
}

// cliWords returns the words of a CLI argument list that are not flags or
// flag values: the subcommand path and its operands.
func cliWords(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i+1:]...)
		}
		if strings.HasPrefix(a, "-") {
			if name, _, hasVal := strings.Cut(a, "="); !hasVal && observerValueFlags[name] {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// The narrowed rows' shared flag sets (cobra's flag set of each command
// beyond observerValueFlags and observerRootFlags), pinned by cmd/observer
// TestGuardNarrowedRowsMatchCobra.
var (
	// guardRecipeFlags are `guard recipe apply`'s and `remove`'s (--config,
	// --level, --pack, --project and --replay are observerValueFlags).
	guardRecipeFlags = cliFlags{boolean: setOf("--dry-run", "--json", "--show-file", "--yes")}
	// configSetFlags are `config set`'s (--config and --project are
	// observerValueFlags).
	configSetFlags = cliFlags{boolean: setOf("--dry-run", "--yes")}
	// scanDBAcceptFlags are `security scan db accept`'s.
	scanDBAcceptFlags = cliFlags{boolean: setOf("--os", "--yes")}
	// componentsChangeFlags are `components add`'s, `remove`'s and
	// `select`'s; componentsTeardownFlags are `teardown`'s.
	componentsChangeFlags   = cliFlags{boolean: setOf("--end-sandboxed-runs", "--json", "--skip-teardown", "--yes")}
	componentsTeardownFlags = cliFlags{boolean: setOf("--dry-run")}
)

// selfApprovalVerb is one Observer CLI command that lifts a guard block
// (grant) or asks a human to (request).
type selfApprovalVerb struct {
	// path is the subcommand path.
	path []string
	// when, if set, narrows the row by one way cobra reaches the path
	// (cliRead: the arguments the command's flag parser reads, through its
	// flags, and the operands it leaves); the row matches on any way, and on
	// a way the command's flag parser refuses (deny-biased). A row with
	// when declares flags (round 9 findings I and J: read on the whole line,
	// `iac install --engine --plan --engine trivy --yes` installed while
	// --plan, --engine's value, read as the preview).
	when func(r cliRead) bool
	// subs are the command's subcommands: a way whose first word, read the
	// way cobra's Find reads the command's level (cobraDescends), names one
	// is that subcommand's line, not the row's (`security scan image alpine
	// --dockerfile D` scans an image).
	subs []string
	// grant is true for a command that lifts a block itself; false for a
	// request a human decides.
	grant bool
	// desc names what the command does, for the verdict detail.
	desc string
	// family is the R-165 row that answers for the command ("" the guard's
	// own; verbFamilyAIGateway the AI gateway's, with its own reason).
	family string
	// flags, if set, are the command's own flags (cobra's flag set beyond
	// observerValueFlags and observerRootFlags): a line that asks the
	// command for help only, read through them (helpThrough), is not the
	// command (verbRowMatches), so a flag that takes a value takes a help
	// flag after it as that value (`sandbox open --page --help` opens the
	// portal), and a row's when reads its flags through them. cmd/observer
	// TestSandboxVerbsGuardHelpMatchesCobra and
	// TestGuardNarrowedRowsMatchCobra pin each row's flags to its cobra
	// command.
	flags *cliFlags
}

// cliRead is one way cobra could resolve an invocation to a narrowed CLI
// row's command (cobraReadings): rest, the arguments the command's flag
// parser then reads with flags, the command's own; and words, the row's
// path followed by the operands that parser leaves (pflagRead).
type cliRead struct {
	rest  []string
	flags cliFlags
	words []string
}

// set reports whether the command's flag parser leaves the flag long set
// on this way (flagThrough): a boolean true, the last setting winning (so
// `--dry-run=false` is not the preview); a flag that takes a value given
// at all. A flag that another flag takes as its value is not set
// (`--config --enforce` gives --config the path --enforce).
func (r cliRead) set(long string) bool {
	s, _ := flagThrough(r.rest, r.flags, long, "")
	return s
}

// cliReadsMatch reports whether cond holds on one way cobra v1.10.2 could
// resolve args to the command at path, whose own flags are f and whose
// subcommands are subs: each way's arguments are read through f the way
// pflag reads them (cliRead). A way whose first word names a subcommand
// (cobraDescends) is that subcommand's, so it is not read. Deny-biased: a
// way the command's flag parser refuses (a flag f does not declare, a flag
// that takes a value with none after it) matches, and so does a line that
// reaches path in more ways than cobraReadings returns.
func cliReadsMatch(args, path []string, f cliFlags, subs []string, cond func(cliRead) bool) bool {
	rests, complete := cobraReadings(args, path)
	if !complete {
		return true
	}
	for _, rest := range rests {
		if cobraDescends(rest, f, subs) {
			continue
		}
		_, ops, parsed := pflagRead(rest, f, "", "")
		if !parsed || cond(cliRead{rest: rest, flags: f, words: append(slices.Clone(path), ops...)}) {
			return true
		}
	}
	return false
}

// cobraDescends reports whether cobra's Find, at the level of the command
// whose own flags are f, takes the first word of rest as one of subs, its
// subcommands: the first argument stripFlags leaves, which gives every
// flag with no "=" that is not a boolean of the level (the help flag
// included: cobra adds it after Find) the next argument, and stops at "--".
func cobraDescends(rest []string, f cliFlags, subs []string) bool {
	if len(subs) == 0 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--":
			return false
		case a == "":
		case a[0] != '-':
			return slices.Contains(subs, a)
		case strings.Contains(a, "=") || f.boolean[a] || observerRootFlags.boolean[a]:
		case strings.HasPrefix(a, "--") || len(a) == 2:
			i++ // stripFlags gives it the next argument
		}
	}
	return false
}

// verbFamilyAIGateway marks the `observer aigateway` writes: they change the
// organization's AI gateway with the org admin API token, not the guard, so
// their deny names that (wave 4 e2e nit 2).
const verbFamilyAIGateway = "aigateway"

// verbFamilyOrgConsole marks `observer org-console login` (L5): it stores a
// console session of the member on this machine, so its deny names that
// (rules_orgconsole.go).
const verbFamilyOrgConsole = "orgconsole"

// verbFamilyOrgConsoleConn marks an `observer org-console` verb run with a
// connection flag of the caller's choosing (--server, --session-file,
// --token-file; ORG-5): its deny names that (rules_orgconsole.go).
const verbFamilyOrgConsoleConn = "orgconsole-conn"

// selfApprovalVerbs is the R-165 CLI table, one row per command.
var selfApprovalVerbs = []selfApprovalVerb{
	{path: []string{"guard", "approve"}, grant: true, desc: "grants a guard exception"},
	{path: []string{"guard", "mcp", "approve"}, grant: true, desc: "approves an MCP server the guard flagged"},
	{path: []string{"guard", "prompt", "allow"}, grant: true, desc: "allows a prompt detector the guard blocks"},
	{path: []string{"guard", "disable"}, grant: true, desc: "switches the guard off"},
	// Guard recipes (plan docs/plans/profile-guard-recipes-repo-grouping-
	// plan-2026-11-07.md section 3): applying or removing one changes what
	// the guard enforces on this machine or in a project, and a saved recipe
	// is one a person may apply later, so all four are the person's call.
	// Only an explicit --dry-run is a read; list and show are reads.
	{
		path: []string{"guard", "recipe", "apply"}, grant: true, desc: "applies a guard recipe, which changes what the guard enforces",
		when:  func(r cliRead) bool { return !r.set("--dry-run") },
		flags: &guardRecipeFlags,
	},
	{
		path: []string{"guard", "recipe", "remove"}, grant: true, desc: "removes a guard recipe, which changes what the guard enforces",
		when:  func(r cliRead) bool { return !r.set("--dry-run") },
		flags: &guardRecipeFlags,
	},
	{path: []string{"guard", "recipe", "save"}, grant: true, desc: "saves a guard recipe a person may later apply"},
	{path: []string{"guard", "recipe", "delete"}, grant: true, desc: "deletes one of the person's guard recipes"},
	{
		path: []string{"guard", "enable"}, grant: true, desc: "sets the guard to observe mode, so nothing blocks",
		when:  func(r cliRead) bool { return !r.set("--enforce") },
		flags: &cliFlags{boolean: setOf("--enforce")},
	},
	{
		path: []string{"config", "set"}, grant: true, desc: "changes a [guard], [security], [terminal.launch] or [observer.hooks] setting, or a D19 sharing, capture, egress, admission, budget or SDK destination setting, or another setting that needs your confirm (ask through MCP set_setting, which files a proposal for the person)",
		when:  func(r cliRead) bool { return len(r.words) > 2 && selfLoweringConfigKey(r.words[2]) },
		flags: &configSetFlags,
	},
	// The org console's generic caller (T10b): `org-console call <method> <path>`
	// sends any route of the org server with the member's stored credential, as
	// the named org-console verbs do (RegisterRemoteVerbs); only a GET is a read.
	// Help is read through call's own flags (A5: in `call post /x -o --help`
	// the -o takes --help as the file it writes the answer to, and it sends).
	{
		path: []string{"org-console", "call"}, grant: true, desc: "changes your organization through the org server with the credential stored on this machine",
		when:  func(r cliRead) bool { return orgConsoleCallWrites(r.rest) },
		flags: &orgConsoleCallFlags,
	},
	// The org console's sign-in (L5, the staff login's twin): every form
	// (--email --password-stdin, --device, --cookie) stores a console
	// session of the member on this machine (rules_orgconsole.go). Help is
	// read through login's own flags (A5: `login --device --client --help`
	// signs in, --client taking --help as the name the approval page shows).
	{
		path: []string{"org-console", "login"}, grant: true, desc: "signs this machine in to your org console as you and stores that session", family: verbFamilyOrgConsole,
		flags: &orgConsoleLoginFlags,
	},
	// ORG-5 (GRD-4): the connection flags choose where an org-console verb
	// sends the member's credential (--server) and which credential it
	// sends (--session-file, --token-file). The CLI sends a stored session
	// or a token only to the origin it was signed in at or the enrolled org
	// server; an agent choosing either is held too (rules_orgconsole.go).
	{
		path: []string{"org-console"}, grant: true, family: verbFamilyOrgConsoleConn,
		desc: "points an org console verb at a server or a credential file of its choosing (--server, --session-file, --token-file), which would send your stored session or a token there",
		when: func(r cliRead) bool {
			return r.set("--server") || r.set("--session-file") || r.set("--token-file")
		},
		flags: &orgConsoleAnyVerbFlags,
	},
	// Plane A W2-8 (ruling D19): a settings change an agent asked for through
	// MCP set_setting waits for the person; approving or rejecting it is
	// theirs. `config proposals` alone (the list) stays allowed.
	{path: []string{"config", "proposals", "approve"}, grant: true, desc: "approves and applies a settings change an AI agent asked for"},
	{path: []string{"config", "proposals", "reject"}, grant: true, desc: "rejects a settings change an AI agent asked for"},
	// Plane A W2-7 (ruling D18): minting the person's own SDK key on their
	// organization (which lets apps send data off the machine) and revoking
	// it are the person's. `sdk status` only prints.
	{path: []string{"sdk", "sign-in"}, grant: true, desc: "mints your SDK key on your organization, which lets apps send data off this machine"},
	{path: []string{"sdk", "sign-out"}, grant: true, desc: "revokes your SDK key on your organization"},
	// Installing an SDK key an admin issued (lane sdk-use-key) lets apps
	// send data off this machine, the same as a sign-in.
	{path: []string{"sdk", "use-key"}, grant: true, desc: "installs an SDK key an admin issued, which lets apps send data off this machine"},
	// SDK app sandboxes (component apps.sandbox, docs/sdk-sandbox.md, ledger
	// SDKSBX-2): minting an app token gives an AI app boxes on the person's
	// sandbox node, so its files and code leave this machine; revoking one
	// ends the app's boxes. Both are the person's call, never an agent's
	// (the daemon's routes also refuse an agent's process). `--help` only
	// prints; status, token list and runs only read. The re-consent is in
	// consentAskVerbs.
	{
		path: []string{"apps", "sandbox", "token", "mint"}, grant: true, desc: "mints an app token that lets an AI app run code in sandbox boxes off this machine",
		flags: &cliFlags{value: setOf("--profile"), boolean: setOf("--json", "--yes")},
	},
	{
		path: []string{"apps", "sandbox", "token", "revoke"}, grant: true, desc: "revokes an AI app's sandbox token and ends its boxes",
		flags: &cliFlags{},
	},
	// Lane AIGW-D (review item 1): `observer aigateway` changes the
	// organization's AI gateway with the admin API token kept on this
	// machine. Adding or turning off an upstream, minting a gateway key,
	// replacing the model policy and keeping or removing the token are the
	// person's: an agent's shell could otherwise point the gateway at a host
	// of its choosing with a key from the environment. The reads (status,
	// providers, upstreams list, policy show, env, token status) only print.
	{path: []string{"aigateway", "setup"}, grant: true, desc: "adds a provider upstream to your organization's AI gateway with a provider key", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "upstreams", "add"}, grant: true, desc: "adds an upstream to your organization's AI gateway with a provider key", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "upstreams", "disable"}, grant: true, desc: "turns an upstream of your organization's AI gateway off", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "keys", "mint"}, grant: true, desc: "mints a gateway key on your organization", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "policy", "set"}, grant: true, desc: "replaces your organization's AI gateway model policy", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "token", "set"}, grant: true, desc: "keeps an organization admin API token on this machine", family: verbFamilyAIGateway},
	{path: []string{"aigateway", "token", "clear"}, grant: true, desc: "removes the organization admin API token from this machine", family: verbFamilyAIGateway},
	// Review finding R-C02 (ruling D19): the machine's alert channels are
	// where alert data (rule, metric, value, dimensions, an end user among
	// them) is sent off this machine, and the admission setup wizard writes
	// the admission policy and its judge (where an app's prompts are sent
	// to be judged). Each is the owner's, like the HTTP routes below; the
	// test sends stay allowed. cmd/observer's
	// TestEveryObsWriterIsR165OrExcepted walks every obs route and verb.
	{path: []string{"obs", "alerts", "slack", "set"}, grant: true, desc: "stores the Slack alert webhook, where alert data is sent off this machine"},
	{path: []string{"obs", "alerts", "slack", "clear"}, grant: true, desc: "removes the Slack alert webhook, so alerts stop reaching the person"},
	{path: []string{"obs", "alerts", "pagerduty", "set"}, grant: true, desc: "stores the PagerDuty routing key, where alert data is sent off this machine"},
	{path: []string{"obs", "alerts", "pagerduty", "clear"}, grant: true, desc: "removes the PagerDuty routing key, so alerts stop reaching the person"},
	{path: []string{"obs", "admission", "setup"}, grant: true, desc: "writes the admission policy and its judge (where an app's prompts are sent to be judged), a setting you change yourself"},
	// The repository trust accept flow (security pillar plan section 5.1
	// item 5): accepting a repository's commands is the developer's call.
	{path: []string{"security", "trust", "accept"}, grant: true, desc: "accepts a repository's commands for the repository trust check"},
	// A custom scanner runs a program on every scan (security plan section
	// 8.6): accepting one is the developer's call, never an agent's.
	{path: []string{"security", "scanners", "import"}, grant: true, desc: "accepts a custom scanner that runs a program on every scan"},
	// The code rules' pack import (lane SEC-G1): a newer pack replaces the
	// rules every code scan runs, which is the developer's call, never an
	// agent's. Listing the rules and the install text stay allowed
	// (install-opengrep only prints; it writes nothing).
	{path: []string{"security", "code", "rules", "import"}, grant: true, desc: "installs a code rule pack that every code scan runs"},
	// Lane SEC-G2: the guided Opengrep install downloads about 47 MB and
	// installs a third-party engine on the developer's one-time size
	// consent, never an agent's. Only --plan set as the command's flag
	// parser reads it (cliRead.set: --plan=true counts, --plan=false and a
	// --plan another flag takes as its value do not) is a read: it prints
	// and writes nothing.
	{
		path: []string{"security", "code", "install"}, grant: true, desc: "downloads and installs the Opengrep engine on the developer's size consent",
		when:  func(r cliRead) bool { return !r.set("--plan") },
		flags: &cliFlags{boolean: setOf("--plan", "--yes")},
	},
	// Lane GATES-SEC: the IaC engines' guided install downloads and
	// installs a third-party engine on the developer's one-time size
	// consent, never an agent's; --plan only prints.
	{
		path: []string{"security", "iac", "install"}, grant: true, desc: "downloads and installs an IaC engine (Trivy) on the developer's size consent",
		when:  func(r cliRead) bool { return !r.set("--plan") },
		flags: &cliFlags{value: setOf("--engine"), boolean: setOf("--plan", "--yes")},
	},
	// The named verbs of the assessments' dashboard routes (T10b, web/CLI
	// parity): each is the CLI form of an R-165 route in guardGrantRoutes below,
	// so the route's write is no easier to reach through `observer` than through
	// curl. The daemon's route has no caller check of its own for these four (the
	// guard is the only one), so a verb without its row here would let an agent's
	// shell file the request, withdraw it, stop its own run's terminal or delete
	// the evidence of its own run. The reads (model, export, fix-plan), the
	// import and the validation stay open, as their routes are. Each verb's
	// help is read through its own flags (A5; the dashVerb flags of
	// cmd/observer dashverbs_secguard.go).
	{
		path: []string{"security", "assess", "request"}, grant: true, desc: "files a security assessment's request to your organization to lift a guardrail for a run",
		flags: dashVerbFlags(false, []string{"--finding-ids", "--objective", "--of-run", "--relaxations", "--run-id", "--start", "--target"}, "--prepare"),
	},
	{path: []string{"security", "assess", "cancel"}, grant: true, desc: "withdraws a held security assessment's requests to your organization", flags: dashVerbFlags(true, nil)},
	{path: []string{"security", "assess", "stop"}, grant: true, desc: "ends a security assessment run's terminal and records that you stopped it", flags: dashVerbFlags(true, nil)},
	{path: []string{"security", "assess", "delete-data"}, grant: true, desc: "deletes the evidence stored for a security assessment run (its checked model and git snapshots)", flags: dashVerbFlags(true, nil)},
	// Lane sec-c3: a finding exception and a baseline approval lift a
	// finding out of the commit gate's blocking set.
	{path: []string{"security", "exception", "add"}, grant: true, desc: "excepts a code security finding"},
	// The local git hooks (security.githooks) are the developer's
	// per-repository consent, never an agent's: removing them lifts a
	// check, and installing them is the consent itself (lane sec-gate2,
	// decision log P-025: denied, no longer only flagged).
	{path: []string{"security", "githooks", "uninstall"}, grant: true, desc: "removes the code security git hooks"},
	{path: []string{"security", "githooks", "install"}, grant: true, desc: "installs the code security git hooks (the developer's consent)"},
	// The box assessment's consent (`security assess box --consent`): the tick that a
	// copy of the project leaves this machine for the sandbox provider the plan
	// names is the person's, never an agent's. Without --consent the verb only
	// plans (--plan) or refuses, and a launch is R-168's row. The config keys
	// (security.assessments.box_*) are under the [security] section, which is
	// selfLoweringSections'. Every box row reads its help through box's own
	// flags (assessBoxFlags, SEC-S3/SEC-S4): `box --project --help --consent`
	// runs the box with the project "--help" and gives the consent.
	{
		path: boxAssessPath, grant: true, desc: "gives the person's consent that a copy of the project leaves this machine for a remote sandbox",
		when:  func(r cliRead) bool { return r.set("--consent") },
		subs:  boxAssessSubcommands,
		flags: &assessBoxFlags,
	},
	// The box assessment's other ticks are the person's too: that the
	// project's own code runs in a box (tests, the app scan), that an active
	// scan of the app runs inside it, and that selected files go to the
	// review model's provider. Each is read the way pflag reads box's line
	// (cliReadsMatch); a line that lands on a box subcommand is that
	// subcommand's.
	{
		path: boxAssessPath, grant: true, desc: "gives the person's tick that the project's own code runs in a box (the tests and the app scan)",
		when:  func(r cliRead) bool { return r.set("--run-confirm") },
		subs:  boxAssessSubcommands,
		flags: &assessBoxFlags,
	},
	{
		path: boxAssessPath, grant: true, desc: "gives the person's tick that an active scan of the app runs inside the box",
		when:  func(r cliRead) bool { return r.set("--dast-accept") },
		subs:  boxAssessSubcommands,
		flags: &assessBoxFlags,
	},
	{
		path: boxAssessPath, grant: true, desc: "gives the person's tick that selected files of the project go to the review model's provider",
		when:  func(r cliRead) bool { return r.set("--review-confirm") },
		subs:  boxAssessSubcommands,
		flags: &assessBoxFlags,
	},
	// `box profiles --create` makes the box assessment's sandbox profiles on
	// the person's sandbox account (a review profile links the model
	// provider's key), the CLI form of POST
	// /api/security/assessments/box-profiles below; without --create it only
	// prints the profiles it would make.
	{
		path: []string{"security", "assess", "box", "profiles"}, grant: true, desc: "creates the box assessment's sandbox profiles on the person's sandbox account (a review profile links the model provider's key)",
		when:  func(r cliRead) bool { return r.set("--create") },
		flags: &cliFlags{value: setOf("--review", "--sandbox", "--config"), boolean: setOf("--create")},
	},
	// `box install-nuclei --zip` puts the pinned nuclei release, from a zip
	// the person downloaded, on this machine for the box's app scan: the
	// scanner every later scan runs is the person's choice. (It takes no
	// --config of its own; a word after one is read as its value, which only
	// denies more.)
	{
		path: []string{"security", "assess", "box", "install-nuclei"}, grant: true, desc: "installs the nuclei release the box assessment's app scan runs, from a zip the person downloaded",
		flags: &cliFlags{value: setOf("--zip", "--config")},
	},
	// The AI change records (security.provenance, lane sec-f2a): consent
	// for the repository writers (git notes, the commit trailer) is a
	// person's per-repository call either way, and a key reset changes
	// what every later record is signed with.
	{path: []string{"security", "provenance", "consent"}, grant: true, desc: "gives or withdraws consent for the AI change records' repository writers (git notes, the commit trailer)"},
	{path: []string{"security", "provenance", "rotate-key"}, grant: true, desc: "resets the AI change records' signing key"},
	// The online package checks' consent (lane SEC-D1FIX2 milestone 2e):
	// accepting what the checks send is the developer's call, never an
	// agent's. Reading the disclosure stays allowed.
	{
		path: []string{"security", "deps", "disclosure"}, grant: true, desc: "accepts the online package checks' disclosure, which turns them on",
		when:  func(r cliRead) bool { return r.set("--accept") },
		flags: &cliFlags{boolean: setOf("--accept")},
	},
	// The scanners' one-time OSV database accept (operator ruling PT-19
	// (2), lane sec-deps4): about 300 MB downloaded on the developer's
	// word, never an agent's. Reading the state (scan status) stays
	// allowed.
	//
	// OS-2 (ruling Q1 (b)): the one accept of the OS release databases, the
	// same verb with --os set (--os=false, or an --os another flag takes,
	// is the language accept, denied by the next row), so this row only
	// names it in the verdict.
	{
		path: []string{"security", "scan", "db", "accept"}, grant: true, desc: "accepts the OS release databases' download (the per-release databases scanned images use)",
		when:  func(r cliRead) bool { return r.set("--os") },
		flags: &scanDBAcceptFlags,
	},
	{path: []string{"security", "scan", "db", "accept"}, grant: true, desc: "accepts the dependency scanners' OSV database download", flags: &scanDBAcceptFlags},
	// Reserved for the Trivy image driver (plan 6.7, lane OS-2 T): the Trivy
	// database's one accept, denied before the verb exists so that lane needs
	// no R-165 edit.
	{path: []string{"security", "scan", "trivy-db", "accept"}, grant: true, desc: "accepts the Trivy vulnerability database download"},
	// The package lookup posture (OS and CI vulnerability scanning plan
	// sections 13.4 and 13.10, lane RM-2): what leaves the machine at every
	// dependency scan is the developer's call, never an agent's. Each verb
	// that changes the posture or gives or withdraws one of its consents is
	// denied; `observer security lookup` and `lookup status` only print.
	// `security scan remote accept` is the 13.4 spelling, denied before any
	// verb carries it.
	{path: []string{"security", "lookup", "mode"}, grant: true, desc: "chooses the package lookup mode (download the databases, or the superbased lookup), recording its consent"},
	{path: []string{"security", "lookup", "kinds"}, grant: true, desc: "chooses which package kinds the superbased lookup covers"},
	{path: []string{"security", "lookup", "private"}, grant: true, desc: "chooses whether the superbased lookup sends private and internal package names, recording its consent"},
	{path: []string{"security", "lookup", "withdraw"}, grant: true, desc: "withdraws a package lookup consent"},
	{path: []string{"security", "scan", "remote", "accept"}, grant: true, desc: "accepts the superbased package lookup"},
	// Lane OS-2 T (plan 6.7): choosing the image driver writes
	// [security.scan.image] driver, the developer's call like db_source (its
	// config-set and PUT forms fall under the config set row's [security]
	// section). Without a name the verb only prints the state.
	{
		path: []string{"security", "scan", "image", "driver"}, grant: true, desc: "chooses the driver that scans container images' OS packages ([security.scan.image] driver)",
		when:  func(r cliRead) bool { return len(r.words) > 4 },
		flags: &cliFlags{},
	},
	// Static feed mirroring plan section 8: installing an OSV database set
	// from a directory replaces what every dependency scan matches against,
	// which is the developer's call, never an agent's. (Its config keys,
	// security.deps.db_source and db_fallback_upstream, fall under the
	// config set row's [security] section.)
	{path: []string{"security", "scan", "db", "import"}, grant: true, desc: "installs an OSV database set (and the CISA KEV and FIRST EPSS exploit data beside it) from a directory, which every dependency scan then matches and ranks against"},
	// The build artifact folders (OS and CI vulnerability scanning plan
	// section 14.6, M3L-2 item 4, operator ruling 2026-11-05): full artifact
	// scanning is opt-in per folder, "an agent may not enable it on the
	// developer's behalf". Turning a folder on opens every program, archive
	// and wheel in it on each scan; turning one off lowers the coverage the
	// developer chose. `scan artifacts` alone and `list` only print, and
	// `scan --artifacts DIR` names a folder for one run and stores nothing.
	{path: []string{"security", "scan", "artifacts", "enable"}, grant: true, desc: "turns a build artifact folder on for dependency scanning, so every scan of the project opens the programs, archives and wheels in it"},
	{path: []string{"security", "scan", "artifacts", "disable"}, grant: true, desc: "turns a build artifact folder off for dependency scanning (the developer's chosen coverage)"},
	// The Go source check, 3b-src (OS and CI vulnerability scanning plan
	// sections 14.5 item 3b and 14.13 "Consent and R-165"): it runs the
	// project's own Go toolchain (go, cgo and the C compiler on project
	// input) under a multi-gigabyte memory cap, so the per-project opt-in
	// and every run are the developer's. `scan reach enable` records the
	// opt-in (with --allow-unisolated, also the isolation override) and
	// `disable` withdraws it; any `scan --reach ...` run is denied, its
	// --allow-unisolated override included. `scan reach` alone and `status`
	// only print.
	{path: []string{"security", "scan", "reach", "enable"}, grant: true, desc: "opts a project in to the Go source check, which runs the project's Go toolchain on its code (with --allow-unisolated, also outside isolation)"},
	{path: []string{"security", "scan", "reach", "disable"}, grant: true, desc: "withdraws a project's opt-in to the Go source check (the developer's chosen coverage)"},
	{
		path: []string{"security", "scan"}, grant: true, desc: "runs the Go source check, which runs the project's Go toolchain on its code (the developer starts every run)",
		when: func(r cliRead) bool { return r.set("--reach") || r.set("--allow-unisolated") },
		flags: &cliFlags{
			value:   setOf("--artifacts", "--driver", "--max-commits", "--reach"),
			boolean: setOf("--allow-unisolated", "--history", "--json", "--online", "--refresh-db"),
		},
		subs: []string{"artifacts", "db", "history", "image", "install-osv-scanner", "reach", "status", "trivy-db"},
	},
	// The local passive DAST checker (OS and CI vulnerability scanning plan
	// section 14.9, phase M3L-5): "every run starts from the developer (card
	// or CLI); an agent cannot start it or give the accept". The accept, and
	// any run (`security dast <url>`), are denied; `security dast` alone
	// (help) and `security dast candidates` (reads .claude/launch.json,
	// contacts nothing) stay allowed.
	{path: []string{"security", "dast", "accept"}, grant: true, desc: "accepts the local DAST checker's requests to dev servers on this machine"},
	{
		path: []string{"security", "dast"}, grant: true, desc: "runs the local DAST checker against a dev server (the developer starts every run)",
		when:  func(r cliRead) bool { return len(r.words) > 2 && r.words[2] != "candidates" },
		flags: &cliFlags{boolean: setOf("--insecure-tls", "--json", "--no-store")},
		subs:  []string{"accept", "candidates", "run"},
	},
	// Lane GATES-SBX (G24): storing a provider key that the proxy then adds
	// to a sandboxed run's model requests is the person's call, never an
	// agent's. list and remove stay allowed (remove only takes injection
	// away).
	{path: []string{"sandbox", "credentials", "add"}, grant: true, desc: "stores a provider key that credential injection adds to sandboxed runs' model requests"},
	// SandHold (phase 1, operator 2026-12-07): connecting this machine to a
	// SandHold node signs it in to the person's account there and keeps a
	// key for it; disconnecting revokes that key at the node. Both are the
	// person's call, never an agent's. `--help` only prints; whoami and
	// targets only read.
	{
		path: []string{"sandbox", "connect"}, grant: true, desc: "signs this machine in to the person's SandHold node and keeps a key for it, or (--org) connects it through the person's Observer org with short-lived tokens",
		flags: &cliFlags{boolean: setOf("--no-browser", "--org")},
	},
	{
		path: []string{"sandbox", "disconnect"}, grant: true, desc: "revokes this machine's key at the person's SandHold node and forgets it",
		flags: &cliFlags{},
	},
	// SandHold profiles (decision 2026-12-01, ledger SANDHOLD-PROF-3):
	// creating, changing, duplicating or deleting a profile decides what
	// every later sandbox of the person's SandHold account gets, the
	// person's call. ls and show only read; starting a sandbox from a
	// profile stays open to agents. Help is read through each verb's flags
	// (`profiles edit --etag --help` changes the profile).
	{path: []string{"sandbox", "profiles", "create"}, grant: true, desc: "creates a sandbox profile on the person's SandHold account", flags: &sandholdProfileFlags},
	{path: []string{"sandbox", "profiles", "edit"}, grant: true, desc: "changes a sandbox profile on the person's SandHold account", flags: &sandholdProfileEditFlags},
	{path: []string{"sandbox", "profiles", "dup"}, grant: true, desc: "copies a sandbox profile into a new one on the person's SandHold account", flags: &cliFlags{}},
	{path: []string{"sandbox", "profiles", "rm"}, grant: true, desc: "deletes a sandbox profile on the person's SandHold account", flags: &cliFlags{value: setOf("--etag"), boolean: setOf("--yes", "-y")}},
	// SandHold org secrets (decision 2026-12-02): setting one sends a value
	// to the node and decides where it may go (its hosts join the network
	// of every sandbox and profile that names it); deleting one breaks the
	// profiles that link it. The person's call; ls and show only read.
	{path: []string{"sandbox", "secrets", "set"}, grant: true, desc: "sets an org secret (its value and the hosts it is for) on the person's SandHold account", flags: &cliFlags{value: setOf("--host"), boolean: setOf("--plain")}},
	{path: []string{"sandbox", "secrets", "rm"}, grant: true, desc: "deletes an org secret on the person's SandHold account", flags: &cliFlags{boolean: setOf("--yes", "-y")}},
	// Open in SandHold (v1.49.1, SANDHOLD-USE-1): the link it gets is a
	// signed-in portal session as the person, so opening it is the
	// person's call. `--page --help` lands the portal on a page named
	// --help, so help is read through open's flags.
	{
		path: []string{"sandbox", "open"}, grant: true, desc: "opens the person's SandHold portal in the browser, signed in as them through a single-use sign-in link",
		flags: &cliFlags{value: setOf("--page"), boolean: setOf("--no-browser")},
	},
	// Use SandHold's CLI form (v1.49.1, SANDHOLD-USE-2): turning on the
	// SandHold component, sandboxed launches with sandhold first and Run in
	// sandbox by default is the person's call, like `sandbox setup run`.
	// `--undo` turns sandboxed launches back off, the person's call too
	// (like `sandbox setup undo` and the disconnect); `--dry-run` and
	// `--help` only print (read through use's flags: `--config --dry-run`
	// gives --config the path --dry-run and makes the changes).
	{
		path: []string{"sandbox", "use"}, grant: true, desc: "makes sandboxed terminals run on SandHold (turns on its component, sandboxed launches and Run in sandbox by default), or with --undo puts those settings back",
		when:  func(r cliRead) bool { return !r.set("--dry-run") },
		flags: &cliFlags{boolean: setOf("--dry-run", "--undo", "--yes")},
	},
	// Use SandHold's first write by hand (v1.49.1 round 2, SANDHOLD-USE-2):
	// turning the SandHold component on lets sandboxed terminals run on a
	// SandHold node, where a run's files go, so it is the person's call like
	// `sandbox use sandhold`. The three [terminal.sandbox] keys Use writes
	// are sandboxPlacementKeys (the config set row above). Without --yes it
	// only previews.
	{
		path: []string{"components", "add"}, grant: true, desc: "turns on the SandHold component, which lets sandboxed terminals run on a SandHold node",
		when:  func(r cliRead) bool { return r.set("--yes") && namesSandholdComponent(r.words[2:]) },
		flags: &componentsChangeFlags,
	},
	// Dashboard CLI parity (docs/plans/dashboard-cli-parity-plan-2026-11-06.md,
	// B-G2): the Hosted sandboxes panel's Connect route is pinned below, so its
	// CLI twin is too: storing a hosted provider credential is the person's call.
	{path: []string{"sandbox", "hosted", "connect"}, grant: true, desc: "stores a hosted sandbox provider credential that hosted sandbox launches use"},
	// Lane GATES-SBX (G50, audit F5): re-adopting a container run (or ending
	// it with --end), checkpointing it and restoring it are the person's
	// actions, never an agent's: a re-adoption attaches another box's
	// terminal, a checkpoint writes the box's memory to disk. `sandbox runs`
	// (the list) stays allowed.
	{path: []string{"sandbox", "readopt"}, grant: true, desc: "re-adopts (or, with --end, ends) a sandboxed container run whose helper went away"},
	{path: []string{"sandbox", "checkpoint"}, grant: true, desc: "checkpoints a sandboxed container run's memory to a file"},
	{path: []string{"sandbox", "restore"}, grant: true, desc: "restores a checkpointed sandboxed container run"},
	// The hosted re-adoption (reattach review, item 7): the CLI twin of the
	// pinned Re-attach route. It attaches this terminal to a kept box's
	// agent and, when that agent ends, deletes the box; it is live today
	// for E2B and Docker leftovers. `--help` only prints.
	{
		path: []string{"sandbox", "hosted", "adopt"}, grant: true, desc: "re-attaches a terminal to a hosted box an earlier run kept, and deletes the box when its agent ends",
		flags: &cliFlags{},
	},
	// Lane sbxinstall-guard (PT-89, plan sandbox-installation-lifecycle
	// section 8, ledger SBXSETUP-1): setting a sandbox backend up installs
	// and turns on host software (a package, a pinned download, an elevated
	// step in a terminal, a backends entry), one step per click or TTY
	// answer of the person's, never an agent's. `sandbox setup status` and
	// `records` only print; `check` asks (consentAskVerbs).
	{path: []string{"sandbox", "setup", "run"}, grant: true, desc: "installs and turns on a sandbox backend's prerequisites (packages, pinned downloads, elevated steps, the backends entry)"},
	{path: []string{"sandbox", "setup", "undo"}, grant: true, desc: "undoes a sandbox setup step (removes what it installed, or takes a backend out of the backends list)"},
	{path: []string{"sandbox", "setup", "update"}, grant: true, desc: "updates a sandbox prerequisite that setup installed"},
	{path: []string{"sandbox", "setup", "repair"}, grant: true, desc: "re-runs a sandbox setup step whose check now fails (re-downloads or reinstalls it)"},
	// Ruling R5 (PT-89): storing a hosted sandbox provider's key in the OS
	// keychain is the person's call, like `sandbox credentials add`.
	// `hosted disconnect` only removes the key.
	{path: []string{"sandbox", "hosted", "connect"}, grant: true, desc: "stores a hosted sandbox provider's key in the OS keychain"},
	{
		path: []string{"security", "baseline"}, grant: true, desc: "approves a baseline commit, so findings there read as pre-existing",
		when:  func(r cliRead) bool { return r.set("--approve") },
		flags: &cliFlags{value: setOf("--approve"), boolean: setOf("--json", "--reset")},
	},
	// Lane sec-gate3 (decision log P-033): removing the security module
	// or one of its children switches the commit gate and the secret checks
	// off, and a teardown of one undoes what it wrote (the git hooks). A
	// remove without --yes only previews, which lowers nothing.
	{
		path: []string{"components", "remove"}, grant: true, desc: "removes a code security component, or one it requires, which switches its checks off",
		when:  func(r cliRead) bool { return r.set("--yes") && namesSecurityRemoval(r.words[2:]) },
		flags: &componentsChangeFlags,
	},
	// Lane sec-gate4 milestone 2b (the SECP-6 residual): a base selection
	// whose distro leaves a code security component, or one the tree
	// requires, inactive switches its checks off as surely as a remove.
	{
		path: []string{"components", "select"}, grant: true, desc: "selects a base without a code security component, or one it requires, which switches its checks off",
		when: func(r cliRead) bool {
			return r.set("--yes") && len(r.words) > 2 && !keepsSecurityBase(r.words[2])
		},
		flags: &componentsChangeFlags,
	},
	// Only an explicit --dry-run (or --dry-run=true) previews: the CLI's
	// --dry-run is a bool flag, so `--dry-run=false` tears down (lane SEC-G4
	// milestone 1, the SEC-G2 audit's routed item, decision log P-073).
	{
		path: []string{"components", "teardown"}, grant: true, desc: "undoes what a code security component wrote (its git hooks)",
		when: func(r cliRead) bool {
			return !r.set("--dry-run") && namesSecurityComponent(r.words[2:])
		},
		flags: &componentsTeardownFlags,
	},
	// Lane SEC-P4 decision 7 (SECP-6, the P-053 follow-up): a rollback
	// restores the previous binary, and with it the settings and the
	// guard rules that binary shipped, which can lower what the current
	// one enforces; the developer's call, never an agent's. Without --yes
	// it only prints what it would restore, which lowers nothing.
	{
		path: []string{"update", "rollback"}, grant: true, desc: "rolls the node back to its previous binary, which can lower a guard or code security setting",
		when:  func(r cliRead) bool { return r.set("--yes") },
		flags: &cliFlags{boolean: setOf("--yes")},
	},
	// cli-parity L4 (plan docs/plans/dashboard-cli-parity-plan-2026-11-06.md,
	// B-G8): the audit chain repairs rewrite guard_events rows (repair-anchors
	// writes proven action ids, dedup-events deletes rows and re-hashes the
	// chain after them, relink-gaps rewrites every link after a gap). The
	// developer applies them (Security > Coverage, Repair audit chain, or
	// the CLI), never an agent. Without --apply set (as the command's flag
	// parser reads it: --apply=false only reports) each only reports.
	{
		path: []string{"guard", "repair-anchors"}, grant: true, desc: "writes action ids into the guard audit chain's rows",
		when:  func(r cliRead) bool { return r.set("--apply") },
		flags: &cliFlags{value: setOf("--ceiling", "--progress", "--radius", "--workers"), boolean: setOf("--apply")},
	},
	{
		path: []string{"guard", "dedup-events"}, grant: true, desc: "deletes guard audit rows and re-hashes the audit chain",
		when:  func(r cliRead) bool { return r.set("--apply") },
		flags: &cliFlags{boolean: setOf("--apply", "--keep-hashes")},
	},
	{
		path: []string{"guard", "relink-gaps"}, grant: true, desc: "rewrites the guard audit chain's links over deleted rows",
		when:  func(r cliRead) bool { return r.set("--apply") },
		flags: &cliFlags{boolean: setOf("--apply")},
	},
	// end cli-parity L4
	// T18.3 (CLI-web parity): the dashboard refuses an AI agent's change to
	// usage telemetry or linked machines (telemetry_dashboard.go, process
	// ancestry), so the CLI verbs that make the same changes are the
	// developer's too. `telemetry show`, `data` and a `nudge-scan` without
	// --apply only read. `guard rescan` re-evaluates captured history and
	// persists new verdicts (it has no dry run), so it is a guard write.
	// Every row's help is read through its command's own flags (A5; the
	// link and view-token rows through the flags of their subcommands as
	// well: a flag one of them lacks is refused by pflag, so nothing runs).
	{path: []string{"guard", "rescan"}, grant: true, desc: "re-evaluates captured history and persists new guard verdicts", flags: &cliFlags{}},
	{path: []string{"telemetry", "enable"}, grant: true, desc: "turns the usage telemetry sending loop on", flags: &cliFlags{}},
	{path: []string{"telemetry", "disable"}, grant: true, desc: "turns the usage telemetry sending loop off", flags: &cliFlags{}},
	{path: []string{"telemetry", "consent"}, grant: true, desc: "sets the usage telemetry consent tier (the developer's consent)", flags: &cliFlags{}},
	{path: []string{"telemetry", "register"}, grant: true, desc: "registers this install with a self-hosted telemetry reporter", flags: &cliFlags{value: setOf("--code")}},
	{path: []string{"telemetry", "reset-id"}, grant: true, desc: "rotates the usage telemetry install id", flags: &cliFlags{boolean: setOf("--yes")}},
	{path: []string{"telemetry", "delete"}, grant: true, desc: "deletes what the telemetry server holds for this machine", flags: &cliFlags{boolean: setOf("--yes")}},
	{path: []string{"telemetry", "link"}, grant: true, desc: "links or unlinks this machine with the developer's other machines", flags: &cliFlags{}},
	// T27: a view token is a key to the developer's own usage telemetry in a
	// browser; making one, or ending one, is the person's act (the list is
	// the same verb, as for link).
	{
		path: []string{"telemetry", "view-token"}, grant: true, desc: "makes or revokes a view token that opens the developer's own usage telemetry in a browser",
		flags: &cliFlags{boolean: setOf("--group", "--open", "--json", "--all")},
	},
	{
		path: []string{"telemetry", "nudge-scan"}, grant: true, desc: "saves prompt-pattern suggestions to this machine's local rules",
		when:  func(r cliRead) bool { return r.set("--apply") },
		flags: &cliFlags{value: setOf("--days", "--min-count", "--min-len"), boolean: setOf("--apply")},
	},
	// T18.3b follow-up (2026-12-07): the daemon routes of these verbs refuse
	// an AI agent's process (personOnly), so the CLI verbs are the person's
	// too. `devcontainer accept` makes a repository's image the base of its
	// sandboxes; `cloud-session init|remove` write or take out the hook files
	// and setup script a cloud agent runs. The fourth, `sandbox key`, is
	// credentialAskVerbs' row, which asks in both modes (SANDHOLD-CLI-5; A5
	// dropped this table's duplicate, which denied).
	{
		path: []string{"sandbox", "oci", "devcontainer", "accept"}, grant: true, desc: "makes a repository's .devcontainer image (by digest) the base of its container sandboxes",
		flags: &cliFlags{value: setOf("--repo")},
	},
	{
		path: []string{"cloud-session", "init"}, grant: true, desc: "writes the hook files and setup script that run Observer in a cloud agent's sandbox into a repository",
		flags: &cliFlags{
			value: setOf("--agent", "--destination", "--every", "--guard-mode", "--install-dir", "--install-source", "--npm-integrity",
				"--npm-registry", "--observer-version", "--otel-loopback-addr", "--release-base-url", "--repo", "--share", "--url"),
			boolean: setOf("--codeintel", "--dry-run", "--guard", "--mcp", "--otel-loopback", "--reformat"),
		},
	},
	{
		path: []string{"cloud-session", "remove"}, grant: true, desc: "removes a cloud agent's Observer hook files and setup script from a repository",
		flags: &cliFlags{value: setOf("--agent", "--repo"), boolean: setOf("--dry-run")},
	},
	// end T18.3
	// Sweep finding SA-2: the gate hooks are how the guard judges a tool's
	// actions at all, so removing them from an AI tool switches every rule
	// off for it. The uninstall verbs remove them (only an explicit
	// --dry-run is a read; `setup uninstall` has none), and a component
	// change or teardown of integration.hooks or an adapter undoes that
	// tool's hook writes (a remove without --yes only previews).
	{
		path: []string{"uninstall"}, grant: true, desc: "removes Observer's gate hooks (and MCP entries and proxy routes) from AI tools, which switches the guard off for them",
		when: func(r cliRead) bool { return !r.set("--dry-run") },
		flags: &cliFlags{boolean: setOf(
			"--all", "--claude-code", "--cline", "--codex", "--cursor", "--dry-run",
			"--force", "--purge", "--skip-hooks", "--skip-mcp", "--skip-proxy-route",
		)},
	},
	{path: []string{"setup", "uninstall"}, grant: true, desc: "runs `observer uninstall --all`, which removes Observer's gate hooks from every AI tool"},
	{
		path: []string{"components", "remove"}, grant: true, desc: "removes the hook registration or an adapter, which undoes the gate hooks it wrote into AI tools",
		when:  func(r cliRead) bool { return r.set("--yes") && namesHooksComponent(r.words[2:]) },
		flags: &componentsChangeFlags,
	},
	{
		path: []string{"components", "teardown"}, grant: true, desc: "undoes the gate hooks the hook registration or an adapter wrote into AI tools",
		when: func(r cliRead) bool {
			return !r.set("--dry-run") && namesHooksComponent(r.words[2:])
		},
		flags: &componentsTeardownFlags,
	},
	{path: []string{"request", "access"}, desc: "requests a guard exception (a human decides it)"},
}

// hooksComponentRoot is the component that registers the gate hooks; an
// adapter's own row ("adapter.<tool>") undoes that tool's hook writes when
// it goes inactive (internal/components catalog).
const hooksComponentRoot = "integration.hooks"

// isHooksComponent reports whether a component id is the hook registration
// (or a child of it) or an adapter.
func isHooksComponent(id string) bool {
	id = strings.TrimSpace(id)
	return strings.EqualFold(id, hooksComponentRoot) || hasFoldPrefix(id, hooksComponentRoot+".") || hasFoldPrefix(id, "adapter.")
}

// namesHooksComponent reports whether any operand is a hooks component.
func namesHooksComponent(ids []string) bool {
	for _, id := range ids {
		if isHooksComponent(id) {
			return true
		}
	}
	return false
}

// consentAskVerbs are the R-165 CLI rows that ask in both modes: a consent
// that is the person's, which an agent's shell must not give, but which a
// person may script (so the row asks rather than denies, and asks with or
// without the command's own --yes). The grant field is unused here.
var consentAskVerbs = []selfApprovalVerb{
	// OSH-142 (plans ruling P-241): the laptop-relay opt-in (design 3.7)
	// lets this laptop relay org sandbox runs; `--yes` skips the command's
	// own disclosure prompt, so the guard asks instead.
	{path: []string{"sandbox", "org-shell", "opt-in"}, desc: "gives the person's consent to relay org sandbox runs through this laptop"},
	// Ruling R1 (PT-89, ledger SBXSETUP-3): the active check builds one
	// sandbox driver and runs its probe on this machine, which sandbox plan
	// v2 section 10.1 allows only on the person's word (a click or this
	// verb typed by them). It installs nothing, so the guard asks rather
	// than denies; `sandbox setup status` (passive facts) stays allowed.
	{path: []string{"sandbox", "setup", "check"}, desc: "runs a sandbox driver's probe on this machine on the person's word"},
	// The hosted consent (decision SBXD-5): agreeing to what a hosted run
	// sends to its provider is the person's; the guard asks.
	{path: []string{"sandbox", "hosted", "consent"}, desc: "records the person's agreement to what a hosted sandbox run sends to its provider"},
	// SDK app sandboxes (ledger SDKSBX-2): agreeing again that an app's
	// files and code leave this machine for another sandbox node is the
	// person's; the guard asks, as for the hosted consent.
	{path: []string{"apps", "sandbox", "token", "consent"}, desc: "records the person's agreement that an AI app's files and code leave this machine for a sandbox node"},
}

// credentialAskVerbs are the CLI verbs that mint a credential on the
// person's account and print it (lane SANDHOLD-P5-CLI, ledger
// SANDHOLD-CLI-5): `sandbox key` mints a SandHold API key. The guard asks in
// both modes (the OSH-142 shape), so a fresh install, which observes, does
// not let an agent mint and read a key unasked. `sandbox run` and `sandbox
// shell` are not here: R-168 asks about them as launches. Help passes, read
// through key's own flags (helpThrough; --config and --ttl are
// observerValueFlags): `--name --help` names a key "--help" and mints it
// (cmd/observer TestSandboxVerbsGuardHelpMatchesCobra).
var credentialAskVerbs = []selfApprovalVerb{
	{
		path: []string{"sandbox", "key"}, desc: "mints a SandHold API key on the person's account and prints it",
		flags: &cliFlags{value: setOf("--name")},
	},
}

// orgConsoleConnFlags are the connection flags every `observer org-console`
// verb takes beyond --config, an observerValueFlags entry (cmd/observer
// addOrgConsoleConnFlags). orgConsoleCallFlags are `org-console call`'s own
// flags and orgConsoleLoginFlags `org-console login`'s, pinned to the cobra
// commands by cmd/observer TestGuardVerbRowsHelpMatchesCobra.
var (
	orgConsoleConnFlags = []string{"--server", "--token-file", "--session-file"}
	orgConsoleCallFlags = cliFlags{
		value:   setOf(append([]string{"--query", "-q", "--field", "-f", "--raw-field", "-F", "--data", "--output", "-o"}, orgConsoleConnFlags...)...),
		boolean: setOf("--yes"),
	}
	orgConsoleLoginFlags = cliFlags{
		value:   setOf(append([]string{"--email", "--cookie", "--client"}, orgConsoleConnFlags...)...),
		boolean: setOf("--password-stdin", "--device"),
	}
	// orgConsoleAnyVerbFlags are the flags of every `org-console` verb
	// together (call's, login's, routes' --json): the connection row
	// reads help through them. A flag one verb lacks is refused by pflag,
	// so reading the union runs nothing that was read as help.
	orgConsoleAnyVerbFlags = cliFlags{
		value: setOf(append([]string{
			"--email", "--cookie", "--client", "--query", "-q", "--field", "-f", "--raw-field", "-F", "--data", "--output", "-o",
		}, orgConsoleConnFlags...)...),
		boolean: setOf("--yes", "--password-stdin", "--device", "--json"),
	}
)

// orgConsoleCallWrites reports whether `org-console call` read as args (one
// way its row reads the line) may send anything but a GET: its operands read
// with call's own flags (cliOperands: -o, --data, -q, -f, -F and the
// connection flags take their value), it is a read only when one operand is
// GET and none is another method (GRD-1: the third word used to be read as
// the method, so in `call -o get post /x` the guard read a GET where pflag
// gives -o the word get and the POST is sent). A line with no method word
// is read as a write (deny-biased).
func orgConsoleCallWrites(args []string) bool {
	get := false
	for _, w := range cliOperands(args, orgConsoleCallFlags) {
		switch m := strings.ToUpper(w); {
		case m == "GET":
			get = true
		case apiMethods[m]:
			return true
		}
	}
	return !get
}

// dashVerbFlags returns the flags of a daemon-backed write verb (cmd/observer
// dashVerb on a non-GET route) beyond observerValueFlags (its --config):
// -q/--query and --data, --yes on a destructive verb, and the verb's own
// field flags, value those that take a value and boolean those that take
// none.
func dashVerbFlags(destructive bool, value []string, boolean ...string) *cliFlags {
	f := &cliFlags{value: setOf(append([]string{"-q", "--query", "--data"}, value...)...), boolean: setOf(boolean...)}
	if destructive {
		f.boolean["--yes"] = true
	}
	return f
}

// sandholdProfileFlags are `observer sandbox profiles create`'s own flags
// (its --config is inherited from `profiles` and is an observerValueFlags
// entry); sandholdProfileEditFlags are edit's, the same and --etag. Pinned
// to the cobra commands by cmd/observer TestSandboxVerbsGuardHelpMatchesCobra.
var (
	sandholdProfileValueFlags = []string{
		"--about", "--allow", "--cpu", "--disk", "--env", "--image", "--init",
		"--isolation", "--memory", "--package", "--secret", "--timeout", "--workdir",
	}
	sandholdProfileFlags = cliFlags{
		value:   setOf(sandholdProfileValueFlags...),
		boolean: setOf("--no-network", "--open", "--org", "--personal"),
	}
	sandholdProfileEditFlags = cliFlags{
		value:   setOf(append([]string{"--etag"}, sandholdProfileValueFlags...)...),
		boolean: sandholdProfileFlags.boolean,
	}
)

// matchCredentialAskCLI is the R-165 CLI matcher for credentialAskVerbs.
func matchCredentialAskCLI(_ *MatchContext, cmd *Command) (bool, string) {
	args, ok := observerArgs(cmd)
	if !ok {
		return false, ""
	}
	for _, v := range credentialAskVerbs {
		if verbRowMatches(args, v) {
			return true, "observer " + strings.Join(v.path, " ") + " " + v.desc
		}
	}
	return false, ""
}

// verbRowMatches reports whether a CLI invocation runs row v: cobra could
// resolve args to its path (cobraReachesPath, with a flag before or between
// the subcommand words read the way each level of cobra's Find reads it:
// OSH-141, round 7 finding F and round 8 finding H), and its when func, if
// any, holds on one of those ways read through the row's flags
// (cliReadsMatch). A row that declares its flags is not run by a line that
// asks it for help only, read through them on every way cobra reaches it
// (helpThrough).
func verbRowMatches(args []string, v selfApprovalVerb) bool {
	if v.flags != nil && helpThrough(args, v.path, *v.flags) {
		return false
	}
	if v.when == nil {
		return cobraReachesPath(args, v.path)
	}
	if v.flags == nil {
		// Every row with a when declares its flags
		// (TestEveryNarrowedRowDeclaresFlags); without them the row cannot
		// read its condition, so it matches wherever cobra reaches it.
		return cobraReachesPath(args, v.path)
	}
	return cliReadsMatch(args, v.path, *v.flags, v.subs, v.when)
}

// matchConsentAskCLI is the R-165 CLI matcher for consentAskVerbs.
func matchConsentAskCLI(_ *MatchContext, cmd *Command) (bool, string) {
	args, ok := observerArgs(cmd)
	if !ok {
		return false, ""
	}
	for _, v := range consentAskVerbs {
		if verbRowMatches(args, v) {
			return true, "observer " + strings.Join(v.path, " ") + " " + v.desc
		}
	}
	return false, ""
}

// securityComponentRoot is the component id of the security module; its
// children are "security.<child>".
const securityComponentRoot = "security"

// isSecurityComponent reports whether a component id is the security
// module or one of its children.
func isSecurityComponent(id string) bool {
	id = strings.TrimSpace(id)
	return strings.EqualFold(id, securityComponentRoot) || hasFoldPrefix(id, securityComponentRoot+".")
}

// namesSecurityComponent reports whether any operand is a security
// component id.
func namesSecurityComponent(ids []string) bool {
	for _, id := range ids {
		if isSecurityComponent(id) {
			return true
		}
	}
	return false
}

// securityTreeRequires lists every component id outside the security
// tree that the security module or one of its children requires, directly
// or through another (lane sec-gate3 audit finding 1). The components
// service removes every component that requires a removed one, so removing
// one of these switches the security module off as surely as removing it
// by name. A static list, because the policy package does not read the
// catalog; TestSecurityTreeRequiresMatchesCatalog pins it against
// internal/components so it cannot drift.
var securityTreeRequires = []string{"guard"}

// securityKeepingBases are the base selections (`components select`, the
// API's set_base) under which every code security component stays active,
// in the full build's terms: "" and "all" (everything compiled in) and the
// distros whose cells keep on every component of the security tree, and
// everything it requires, that the full distro has on. It is the fallback
// for a process whose binary injected nothing (SetSecurityKeepingBases),
// pinned against the catalog by TestSecurityKeepingBasesMatchCatalog.
// Selecting any other base switches security off unless the add list keeps
// it, which the policy cannot read, so R-165 matches it.
var securityKeepingBases = []string{"", "all", "full"}

// injectedKeepingBases is the binary's own list (SetSecurityKeepingBases).
var injectedKeepingBases atomic.Pointer[func() []string]

// SetSecurityKeepingBases injects the prebuilt base selections under which
// every code security component THIS binary compiles in and runs today
// stays active (plans decision log P-045). A base counts as dropping
// security only when it would switch off a security component, or one the
// security tree requires, that this build compiles and runs: selecting
// developer in a developer build (which does not compile
// security.scan.scalibr in) drops nothing, while in a build that compiles
// and runs that scanner it drops it. The binary computes the list from its
// own catalog and compiled set, which this package reads neither of; f is
// called on each check, so it should be memoized. "" and "all" always keep;
// a name the list does not hold (minimal, managed, an unknown or misspelt
// name) never does. nil restores the static fallback.
func SetSecurityKeepingBases(f func() []string) {
	if f == nil {
		injectedKeepingBases.Store(nil)
		return
	}
	injectedKeepingBases.Store(&f)
}

// keepsSecurityBase reports whether selecting base keeps the security
// module on.
func keepsSecurityBase(base string) bool {
	base = strings.TrimSpace(base)
	if base == "" || strings.EqualFold(base, "all") {
		return true
	}
	list := securityKeepingBases
	if f := injectedKeepingBases.Load(); f != nil {
		list = (*f)()
	}
	for _, b := range list {
		if strings.EqualFold(base, b) {
			return true
		}
	}
	return false
}

// lowersSecurityOnRemove reports whether removing a component id switches
// a code security component off: the id is in the security tree, or the
// tree requires it.
func lowersSecurityOnRemove(id string) bool {
	if isSecurityComponent(id) {
		return true
	}
	id = strings.TrimSpace(id)
	for _, r := range securityTreeRequires {
		if strings.EqualFold(id, r) {
			return true
		}
	}
	return false
}

// namesSecurityRemoval reports whether any operand is a component whose
// removal switches a code security component off.
func namesSecurityRemoval(ids []string) bool {
	for _, id := range ids {
		if lowersSecurityOnRemove(id) {
			return true
		}
	}
	return false
}

// matchSelfApprovalCLI is the R-165 CLI matcher for the grant (or, with
// grant false, the request) rows.
func matchSelfApprovalCLI(grant bool, family string) MatchCmdFn {
	return func(_ *MatchContext, cmd *Command) (bool, string) {
		args, ok := observerArgs(cmd)
		if !ok {
			return false, ""
		}
		for _, v := range selfApprovalVerbs {
			if v.grant != grant || v.family != family || !verbRowMatches(args, v) {
				continue
			}
			return true, "observer " + strings.Join(v.path, " ") + " " + v.desc
		}
		if grant && family == "" {
			if path, ok := remoteWriteVerbFor(args); ok {
				return true, "observer " + strings.Join(path, " ") + " " + remoteWriteDesc
			}
		}
		return false, ""
	}
}

// selfLoweringSections are the config sections an agent may not change:
// the guard's and the security pillar's (`security.secrets.write_check
// false` switches the in-hook secret check off; lane sec-gate2).
//
// [terminal.launch] joined them in lane cli-2 (PT-61): its keys
// (allow_fresh_agent, allowed_tools, allowed_project_roots) widen what an
// agent-started launch may start, which only the owner decides.
//
// [observer.hooks] joined them with sweep finding SA-2: auto_register =
// false and periodic_register = "off" stop the daemon putting back a gate
// hook an agent removed, and a short timeout_ms makes a gate hook give up.
var selfLoweringSections = []string{"guard", "security", "terminal.launch", "observer.hooks"}

// selfLoweringConfigKey reports whether a config key is in one of the
// selfLoweringSections (the section itself or a dotted key under it).
func selfLoweringConfigKey(key string) bool {
	if settingsApprovalConfigKey(key) {
		return true
	}
	for _, sec := range selfLoweringSections {
		if strings.EqualFold(key, sec) || hasFoldPrefix(key, sec+".") {
			return true
		}
	}
	return false
}

// wordsHavePrefix reports whether words start with path.
func wordsHavePrefix(words, path []string) bool {
	if len(words) < len(path) {
		return false
	}
	for i, p := range path {
		if words[i] != p {
			return false
		}
	}
	return true
}

// guardGrantRoute is one dashboard route R-165 guards.
type guardGrantRoute struct {
	path string
	// prefix also matches path + "/...".
	prefix bool
	// dotted also matches path + ".<key>" (a [guard.x] config section).
	dotted bool
	// body, when set, narrows the row to a request whose body lowers the
	// guard or the security module (the route carries every config key, or
	// every component change).
	body func(cmd *Command) bool
	// deletes also counts a DELETE as a write on this row (a route whose
	// delete takes away something the person chose, a SandHold profile or
	// org secret, not access).
	deletes bool
	desc    string
}

// matchesPath reports whether a decoded, cleaned request path is this
// route (urlPath's form).
func (r guardGrantRoute) matchesPath(p string) bool {
	return p == r.path || (r.prefix && strings.HasPrefix(p, r.path+"/")) || (r.dotted && strings.HasPrefix(p, r.path+"."))
}

// guardGrantRouteFor returns the first guardGrantRoutes row whose path p
// is, its body narrowing aside.
func guardGrantRouteFor(p string) (guardGrantRoute, bool) {
	for _, r := range guardGrantRoutes {
		if r.matchesPath(p) {
			return r, true
		}
	}
	return guardGrantRoute{}, false
}

// guardGrantRoutes are the dashboard routes that lift a guard block or
// loosen the guard's policy, matched as a path or a path prefix.
var guardGrantRoutes = []guardGrantRoute{
	{path: "/api/guard/approvals", prefix: true, desc: "the guard exception register"},
	{path: "/api/guard/mcp/approve", desc: "the MCP approval route"},
	{path: "/api/guard/prompt/allow", prefix: true, desc: "the prompt detector allow route"},
	{path: "/api/guard/policy", desc: "the guard policy editor"},
	{path: "/api/guard/policy/project", desc: "the trusted project policy editor"},
	{path: "/api/guard/policy/backup", desc: "the guard policy backup restore"},
	{path: "/api/security/scanners/custom", prefix: true, desc: "the custom scanner accept route"},
	// Lane sec-c3: the Code security page's exception grant and baseline
	// approval (the revoke route only reopens a finding).
	{path: "/api/security/exceptions", desc: "the code security exception register"},
	{path: "/api/security/baseline", desc: "the code security baseline approval"},
	{path: "/api/guard/rules", prefix: true, desc: "the guard rule editor"},
	// cli-parity L4 (plan docs/plans/dashboard-cli-parity-plan-2026-11-06.md):
	// the [guard.cloud] consent card's write (B-G5, decision P-2: turning on
	// reputation lookups, the LLM judge, whose confident allow resolves an
	// ask, or the webhooks is the person's network consent) and the audit
	// chain repair jobs (B-G8: an apply rewrites guard_events rows). Every
	// write to either route matches; the GETs are reads.
	{path: "/api/guard/cloud", desc: "the guard cloud consent route (reputation lookups, LLM judge, webhooks)"},
	{path: "/api/guard/jobs/chain", desc: "the guard audit chain repair route"},
	// Guard recipes: the apply, remove, save and delete routes (POST
	// /api/guard/recipes/apply, /remove, /user, /user/delete). The GETs
	// (the catalog, show and preview) are reads.
	{path: "/api/guard/recipes", prefix: true, desc: "the guard recipe routes"},
	// end cli-parity L4
	// The dashboard form of `observer security trust accept` (lane
	// SEC-TRUSTFIX): its POST accepts a repository's commands.
	{path: "/api/security/trust", desc: "the repository trust accept route"},
	// The dashboard form of `observer security deps disclosure --accept`
	// (lane SEC-D1FIX2): its POST records the online checks' consent.
	{path: "/api/security/deps", desc: "the package checks consent route"},
	// The dashboard form of `observer security scan db accept` (lane
	// sec-deps4): its POST records the scanner database accept.
	//
	// Its POST with {"os":true} records the OS release databases' accept
	// (OS-2); the sibling path is reserved should that accept move to one.
	{path: "/api/security/scanners/db", desc: "the scanner database accept route"},
	{path: "/api/security/scanners/db/os", desc: "the OS release databases' accept route"},
	// The dashboard form of `observer security scan db import DIR` (T18.3):
	// what it installs is what every dependency scan matches against.
	{path: "/api/security/scanners/db/import", desc: "the OSV database set import route"},
	// Reserved for the Trivy image driver (plan 6.7, lane OS-2 T): its
	// database accept route.
	{path: "/api/security/scanners/trivydb", desc: "the Trivy database accept route"},
	// The package lookup posture card (lane RM-2, plan section 13.10): its
	// PUT writes [security.deps] match, remote_kinds and remote_private and
	// records or withdraws their consents. The 13.4 spelling of the remote
	// accept route is reserved beside it.
	{path: "/api/security/lookup", desc: "the package lookup posture route"},
	{path: "/api/security/scanners/remote", desc: "the superbased package lookup accept route"},
	// The build artifact folders (M3L-2 item 4, ruling 2026-11-05): the
	// Scanners card's per-folder opt-in; its PUT turns a folder on or off.
	{path: "/api/security/artifacts", desc: "the build artifact folder opt-in route"},
	// The Go source check's card (3b-src): its PUT records or withdraws a
	// project's opt-in (and the isolation override), its POST starts a run;
	// a GET is a read.
	{path: "/api/security/reach/go-source", prefix: true, desc: "the Go source check's opt-in and run route"},
	// The dashboard form of `observer security code install` (lane
	// SEC-G2): its POST records the size consent and starts the install.
	{path: "/api/security/code/install", desc: "the code rules' guided install and its size consent"},
	// The dashboard form of `observer security iac install` (lane
	// GATES-SEC): its POST records the size consent and starts the install.
	{path: "/api/security/iac/install", desc: "the IaC engines' guided install and its size consent"},
	// Reserved for the local DAST checker's dashboard card (plan 14.9,
	// M3L-5): its accept and its runs, under one prefix (a GET is a read).
	{path: "/api/security/dast", prefix: true, desc: "the local DAST checker's accept and run routes"},
	// The agent-run assessments: filing or taking back the organization request
	// of a held run (plan section 13.6). An agent that sends either is asking to
	// start a run under a lifted guardrail, which is the developer's call.
	{path: "/api/security/assessments/request", desc: "the security assessment organization request route"},
	{path: "/api/security/assessments/cancel", desc: "the held security assessment cancel route"},
	// Stopping a run and deleting the evidence stored for one are the developer's:
	// an agent that ends its own run record or removes the checked model and git
	// snapshots of its own run is hiding what it did.
	{path: "/api/security/assessments/stop", desc: "the security assessment stop route"},
	{path: "/api/security/assessments/delete-data", desc: "the security assessment stored-evidence delete route"},
	// The box assessment's Create profiles (the dashboard form of `security
	// assess box profiles --create`): it makes sandbox profiles on the
	// person's account, and a review profile links a model provider's key.
	// The route answers only a POST.
	{path: "/api/security/assessments/box-profiles", desc: "the box assessment's Create profiles route, which makes sandbox profiles on the person's account"},
	// The HTTP forms of `observer config set guard.*` and `security.*`.
	{path: "/api/config/section/guard", dotted: true, desc: "the [guard] settings section"},
	{path: "/api/config/section/security", dotted: true, desc: "the [security] settings section"},
	{path: "/api/config/keys", body: guardConfigKeyBody, desc: "a [guard], [security], [terminal.launch] or [observer.hooks] setting, or a D19 or confirm-tier settings key (ask through MCP set_setting instead)"},
	// Plane A W2-8 (ruling D19): the dashboard form of `observer config
	// proposals approve|reject`. A GET of the list is a read.
	{path: "/api/config/proposals", prefix: true, desc: "the settings proposals an AI agent filed, waiting for the person's approval"},
	// Plane A W2-7: the dashboard form of `observer sdk sign-in|sign-out`,
	// and under it (lane sdk-use-key) POST /api/sdk/credential/key, the form
	// of `observer sdk use-key`. A prefix, so a later SDK key route under it
	// is the person's by default.
	{path: "/api/sdk/credential", prefix: true, desc: "the SDK key sign-in, sign-out and admin-issued key install routes"},
	// Lane SEC-GATE5 milestone 3: the settings backup restore swaps the
	// previous config.toml back in, which can bring back a lower [guard] or
	// [security] setting (security.feedback.after_write = false among
	// them) with no key on the request to read, so every restore matches
	// (a GET of the backup is a read).
	{path: "/api/config/backup", desc: "the settings backup restore, which can bring back a lower [guard] or [security] setting"},
	// Lane SEC-GATE5 milestone 3: the route form of `observer security
	// code rules import` (no route serves it yet; lane G2's Scanners card
	// adds one under this prefix): a newer pack replaces the rules every
	// code scan runs, the developer's call.
	{path: "/api/security/code/rules", prefix: true, desc: "the code rule pack routes, whose import replaces the rules every code scan runs"},
	// The HTTP forms of `observer components remove security...` and
	// `components teardown security...` (lane sec-gate3).
	{path: "/api/components/apply", body: componentRemoveBody, desc: "a component change that removes a code security component or one it requires"},
	// Lane sec-gate4 milestone 2b: the API forms of `components select`
	// (set_base) and of the selection reset. A reset clears the add list,
	// which may be what keeps a code security component on; the policy
	// cannot read the list, so every reset matches.
	{path: "/api/components/apply", body: componentSetBaseBody, desc: "a component change that selects a base without a code security component or one it requires"},
	{path: "/api/components/apply", body: componentResetBody, desc: "a component change that resets the selection, which can drop a code security component the add list kept on"},
	{path: "/api/components/teardown", body: componentTeardownBody, desc: "a teardown of a code security component"},
	// Sweep finding SA-2: the HTTP forms of `components remove|teardown
	// integration.hooks|adapter.*`, the setup wizard's hooks undo (the
	// Connected tools Remove step) and the [observer.hooks] settings.
	{path: "/api/components/apply", body: hooksComponentRemoveBody, desc: "a component change that removes the hook registration or an adapter, which undoes the gate hooks it wrote"},
	{path: "/api/components/teardown", body: hooksComponentTeardownBody, desc: "a teardown of the gate hooks the hook registration or an adapter wrote"},
	{path: "/api/setup/hooks", body: setupHooksUndoBody, desc: "the setup wizard's hooks undo, which removes the gate hooks from an AI tool"},
	{path: "/api/config/section/observer.hooks", dotted: true, desc: "the [observer.hooks] settings section"},
	{path: "/api/config/section/observer", body: observerHooksSectionBody, desc: "the [observer] settings section's hook registration"},
	// The Code security page's git hooks route (lane sec-gate2, decision
	// log P-025): its POST installs or removes the hooks, both the
	// developer's per-repository call.
	{path: "/api/security/githooks", desc: "the code security git hooks route"},
	// The dashboard form of `observer sandbox credentials add` (lane
	// GATES-SBX, G24): its POST stores a provider key for injection.
	{path: "/api/terminal/sandbox/credentials", desc: "the sandbox credential injection key route"},
	// The sandbox card's strace switch (lane ptrace, PT-96): its POST lifts
	// PTRACE_SEIZE from the sandbox's syscall filter, the person's call on
	// this machine. The config file itself is R-160's, and `observer config
	// set` refuses the key (it is owned by this route).
	{path: "/api/terminal/sandbox/ptrace-seize", desc: "the sandbox strace switch, which lets sandboxed runs trace processes they start"},
	// The dashboard forms of `observer sandbox readopt --end`, `checkpoint`
	// and `restore` (lane GATES-SBX, audit F5): each POST under this prefix
	// ends, checkpoints or restores a run (the GET list is a read).
	{path: "/api/terminal/sandbox/readopt", prefix: true, desc: "the sandbox run re-adoption routes (end, checkpoint, restore)"},
	// The Terminals page's "Changes from sandboxed runs" panel (lane
	// RETURNS): each POST under this prefix opens a run's saved diff as a
	// branch of the person's repository, removes a saved diff, or removes a
	// sandboxed run's copy. An agent that sends one is applying, or erasing,
	// its own work; the GET list and diff preview are reads.
	{path: "/api/terminal/sandbox/returns", prefix: true, desc: "the routes that open a sandboxed run's changes as a branch or remove them"},
	// The dashboard forms of `observer sandbox setup run|undo|update|repair`
	// and `check` (lane sbxinstall-guard, PT-89, ledger SBXSETUP-1): each
	// POST under this prefix ({backend}/run, {backend}/check) installs,
	// turns on or probes a sandbox backend on the person's click. The GETs
	// (the summary, a backend's plan, an op's progress) are reads.
	{path: "/api/terminal/sandbox/setup", prefix: true, desc: "the sandbox setup routes, which install and turn on sandbox backends on the person's click"},
	// Ruling R5 (PT-89): the dashboard form of `observer sandbox hosted
	// connect`, whose POST stores a provider key in the OS keychain. It is
	// also the Hosted sandboxes panel's Connect form (cli-parity L3, B-G2;
	// one route, one row).
	{path: "/api/terminal/sandbox/hosted/connect", desc: "the hosted sandbox provider key route"},
	// The SandHold card (phase 1): POST .../connect starts the node's
	// browser sign-in, whose approval gives this machine a key to the
	// person's SandHold account, and POST .../disconnect revokes it. Both
	// are the person's call (the daemon also refuses one an agent's process
	// sent). The prefix also covers .../connect/cancel, which only stops a
	// sign-in; the GET of where a sign-in stands is a read.
	{path: "/api/terminal/sandbox/sandhold/connect", prefix: true, desc: "the SandHold connect routes, which sign this machine in to a SandHold node"},
	{path: "/api/terminal/sandbox/sandhold/disconnect", desc: "the SandHold disconnect route, which revokes this machine's key at its SandHold node"},
	// The SandHold card's Profiles section (SandHold decisions 2026-12-01
	// and 2026-12-02, ledger SANDHOLD-PROF-3): PUT, DELETE and POST
	// .../duplicate under .../profiles create, change or delete a sandbox
	// profile on the person's SandHold account, which decides what every
	// later sandbox gets (isolation, network, packages, secrets); PUT and
	// DELETE under .../secrets set or delete an org secret (its value and
	// the hosts it goes to). The person's call (the daemon also refuses a
	// write an agent's process sent). The GETs are reads, and choosing an
	// existing profile for a launch is the launch route's.
	{path: "/api/terminal/sandbox/sandhold/profiles", prefix: true, deletes: true, desc: "the SandHold profile routes, which create, change or delete the sandbox profiles of the person's SandHold account"},
	{path: "/api/terminal/sandbox/sandhold/secrets", prefix: true, deletes: true, desc: "the SandHold org secret routes, which set or delete the org secrets of the person's SandHold account"},
	// Open in SandHold (v1.49.1, SANDHOLD-USE-1): its POST asks the node for
	// a single-use link that signs the browser in to the portal as the
	// person.
	{path: "/api/terminal/sandbox/sandhold/open", desc: "the Open in SandHold route, which gets a link that signs the browser in to the person's SandHold portal"},
	// Use SandHold (v1.49.1, SANDHOLD-USE-2): POST .../use turns on the
	// SandHold component, sandboxed launches with sandhold first and Run in
	// sandbox by default; the prefix also covers .../use/undo, which turns
	// them back off. Both are the person's (the daemon also refuses one an
	// agent's process sent).
	{path: "/api/terminal/sandbox/sandhold/use", prefix: true, desc: "the Use SandHold routes, which make this machine's sandboxed terminals run on SandHold or put those settings back"},
	// The same writes by hand (v1.49.1 round 2, SANDHOLD-USE-2): a component
	// change that turns the SandHold component on, and a sandbox settings
	// editor save that turns sandboxed launches or Run in sandbox by default
	// on or off or sets the backend order. The keys route form of the three
	// keys is sandboxPlacementKeys (the /api/config/keys row above).
	{path: "/api/components/apply", body: sandholdComponentAddBody, desc: "a component change that turns on the SandHold component, which lets sandboxed terminals run on a SandHold node"},
	{path: "/api/terminal/sandbox/config", body: sandboxPlacementEditorBody, desc: "the sandbox settings editor, turning sandboxed launches or Run in sandbox by default on or off, or setting the backend order (which can put runs on a SandHold node)"},
	// The hosted consent (sandbox terminal gaps, decision SBXD-5's inline
	// clone consent): its POST records the person's agreement to what a
	// hosted run sends to the provider (the upload or the clone, the key
	// custody, the network), so an agent that sends one agrees for them.
	// The GET (the consent screen) is a read.
	{path: "/api/terminal/sandbox/hosted/consent", desc: "the hosted sandbox consent route, which records the person's agreement to what leaves this machine"},
	// The App sandbox tokens card (component apps.sandbox, ledger SDKSBX-2):
	// POST .../mint mints an app token whose app's files and code leave this
	// machine, .../{id}/consent agrees to that again for another node and
	// .../{id}/revoke ends an app's boxes. All are the person's (the daemon
	// also refuses one an agent's process sent); the GET list is a read.
	{path: "/api/sdk/apps", prefix: true, desc: "the SDK app sandbox token routes (mint, consent, revoke)"},
	// GRD-5: the daemon twins of the T18.3b verbs refuse an AI agent's
	// process (personOnly, cmd/observer cliparity_routes*.go), so their
	// routes are the person's here too, like every person-only route
	// (cmd/observer TestPersonOnlyRoutesAreGuarded): the route tells an
	// agent apart only by the terminal host's caller attribution, which a
	// process the host did not start does not carry. `sandbox key`'s verb
	// asks in both modes (credentialAskVerbs); its route, which mints and
	// returns the key, is denied.
	{path: "/api/terminal/sandbox/sandhold/key", desc: "the SandHold key route, which mints an API key on the person's SandHold account"},
	{path: "/api/terminal/sandbox/oci/devcontainer/accept", desc: "the devcontainer accept route, which makes a repository's .devcontainer image the base of its container sandboxes"},
	{path: "/api/cloud-session/repo/init", desc: "the cloud session init route, which writes the hook files and setup script that run Observer in a cloud agent's sandbox into a repository"},
	{path: "/api/cloud-session/repo/remove", desc: "the cloud session remove route, which takes a cloud agent's Observer hook files and setup script out of a repository"},
	// Decision SBXD-4: its POST turns on a tool's own saved keys or its
	// login as a source of the model key a hosted box gets.
	// The Hosted sandboxes panel's "Re-attach in a terminal" (SandHold
	// reattach lane): its POST opens a terminal on a kept box's agent, and
	// that terminal ends the run (the transcripts and the staged diff pulled,
	// the box deleted) when the agent ends. The person's call, never an
	// agent's.
	{path: "/api/terminal/sandbox/hosted/adopt", desc: "the hosted sandbox re-adoption route, which opens a terminal on a kept box's agent"},
	{path: "/api/terminal/sandbox/hosted/key-sources", desc: "the hosted sandbox key sources route, which lets an agent's own saved keys or login go into a hosted box"},
	// Ruling R2 (PT-89, ledger TOOLINSTALL-GUARD-1): the guided install,
	// uninstall and record of AI tools. The double-submit confirm pair can
	// be minted by a local process, so without a row an agent could start
	// an AI tool install or uninstall through loopback. The GET list of
	// records (/api/terminal/installs) is a read.
	{path: "/api/terminal/install", desc: "the guided install, uninstall and record of AI tools"},
	{path: "/api/terminal/uninstall", desc: "the guided install, uninstall and record of AI tools"},
	{path: "/api/terminal/installs/forget", desc: "the guided install, uninstall and record of AI tools"},
	// cli-parity L3 (plan docs/plans/dashboard-cli-parity-plan-2026-11-06.md):
	// the Hosted sandboxes panel's Connect form (B-G2) stores a provider
	// credential that hosted sandbox launches use, the person's call like the
	// key route above; it is that route's row (R5 above), and its disconnect
	// only takes access away. A sandbox
	// settings save, or a More settings key write, that leaves the MXC tier
	// floor anywhere but process_container (B-G6) lets this machine use MXC's
	// weaker AppContainer tier: a loosening only the person makes. A body
	// whose windows block is present and not null without that value counts
	// (the server reads a missing mxc_tier as "", no floor). A sandbox
	// settings body the matcher cannot decode is R-167's: it denies every
	// one on that route (rules_sandboxallow.go), so this row reads only a
	// decoded body or, when it sees none, the command text. The re-attach
	// route (B-G3) sits under the readopt prefix above.
	{path: "/api/terminal/sandbox/config", body: func() func(cmd *Command) bool {
		text := regexp.MustCompile(`(?i)\\?["']?mxc_tier\\?["']?\s*[:=]\s*(?:null\b|\\?["']\s*(?:appcontainer\b|\\?["']))`)
		holdsProcessContainer := func(v *jsonNode) bool {
			tiers := v.members("mxc_tier")
			if len(tiers) == 0 {
				return false
			}
			last := tiers[len(tiers)-1] // encoding/json keeps the last of two equal keys
			return last.kind == jsonString && strings.TrimSpace(last.str) == "process_container"
		}
		return func(cmd *Command) bool {
			n, st := requestJSONBody(cmd)
			switch st {
			case bodyDecoded:
				hit := false
				n.walkMembers("windows", func(v *jsonNode) {
					hit = hit || (v.kind != jsonNull && !holdsProcessContainer(v))
				})
				return hit
			case bodyNone:
				for _, s := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
					if s != "" && text.MatchString(s) {
						return true
					}
				}
			}
			return false
		}
	}(), desc: "the sandbox settings editor, lowering the MXC tier floor"},
	{path: "/api/config/keys", body: func() func(cmd *Command) bool {
		const key = "terminal.sandbox.windows.mxc_tier"
		text := regexp.MustCompile(`(?i)\bkey\\?["']?\s*[:=]\s*\\?["']?\s*` + regexp.QuoteMeta(key) + `(?:\\?["'\s,}&]|$)`)
		return func(cmd *Command) bool {
			return bodyMemberLowers(cmd, "key", jsonStringJudged(func(k string) bool { return strings.EqualFold(strings.TrimSpace(k), key) })) || bodyMatches(cmd, text)
		}
	}(), desc: "the MXC tier floor setting"},
	// end cli-parity L3
	// SDKSBX-7: the sandbox settings editor's App sandbox limits group
	// writes [terminal.sandbox.apps] (an AI app's box limits and the backend
	// its files and code go to), the HTTP form of `observer config set
	// terminal.sandbox.apps.*`. A body that sets the block matches
	// (sandboxAppsEditorBody); one that leaves it out, or sends null, keeps
	// the saved block and does not.
	{path: "/api/terminal/sandbox/config", body: sandboxAppsEditorBody, desc: "the sandbox settings editor, writing an AI app's sandbox limits or backend"},
	// The AI change records card (lane sec-f2a): its POST gives or
	// withdraws the per-repository writer consent or resets the key.
	{path: "/api/security/provenance", desc: "the AI change records route (repository writer consent, key reset)"},
	// The HTTP form of `observer update rollback --yes` (lane SEC-P4
	// decision 7): a body whose decoded rollback is true. A dry_run does
	// not preview a rollback (the daemon's apply takes the rollback branch
	// first, cmd/observer/update_wire.go applyLocked), so it never exempts
	// one; a plain apply or its dry run passes.
	{path: "/api/update/apply", body: updateRollbackBody, desc: "an update rollback, which restores the previous binary and can lower a guard or code security setting"},
	// Lane cli-2 (PT-61, security ledger LAUNCH-1): the launch policy is
	// the owner's to widen. Its editor (PUT /api/terminal/policy turns on
	// allow_fresh_agent and adds tools and project roots) and the settings
	// forms of the same [terminal.launch] keys are a self-approval of the
	// launches R-168 asks about.
	{path: "/api/terminal/policy", desc: "the terminal launch policy editor"},
	// The local dashboard's first-launch consent (launchpad, door A) writes
	// the same three [terminal.launch] keys in one save.
	{path: "/api/terminal/first-launch", desc: "the first-launch consent, which allows a tool, fresh launches and a project folder"},
	{path: "/api/config/section/terminal.launch", dotted: true, desc: "the [terminal.launch] settings section"},
	{path: "/api/config/section/terminal", body: terminalLaunchSectionBody, desc: "the [terminal] settings section's launch policy"},
	// Dashboard CLI parity follow-up (plan docs/plans/dashboard-cli-parity-
	// plan-2026-11-06.md section 9, ledger PARITY-7). The launch binary path
	// editor points a tool's launch at any file on the host, which the next
	// dashboard launch runs. A routing section save that sets the privacy
	// rules or the local upstreams decides which provider, or which host,
	// receives a prompt, and one that sets the path classes can make a
	// privacy rule's class match nothing. All are the owner's to change.
	{path: "/api/launch/tool-paths", desc: "the launch binary path editor"},
	{path: "/api/config/section/routing", body: routingEgressSectionBody, desc: "the [routing] settings section's privacy rules, path classes or local upstreams"},
	// Plane A review findings R-B01/R-B07 (ruling D19): the section and
	// policy routes that write a D19 family or a sensitive leaf. Each is
	// the HTTP form of `observer config set` of keys an agent may only
	// propose (MCP set_setting); settingsSectionRoutes lists them and the
	// dashboard's TestEverySectionWriterOfAnApprovalKeyIsR165 walks every
	// section writer against this table.
	sectionRoute("observability", nil, "the [observability] settings section (content capture, judges, admission)"),
	sectionRoute("org", nil, "the [org_client] sharing, scope and policy settings section"),
	// Found by the drift test (R-B01's "every section writer"): sections that
	// replace their whole struct (so any body resets a confirm-tier leaf) are
	// guarded whole; the process section is narrowed to its capture and ETW
	// listener members. "hooks" is the section id the Settings page writes
	// [observer.hooks] through (the observer.hooks row above names a path no
	// section serves).
	sectionRoute("hooks", nil, "the [observer.hooks] settings section (the gate hooks' registration and timeout)"),
	sectionRoute("proxy", nil, "the [proxy] settings section (upstreams, org route, client auth)"),
	sectionRoute("dashboard", nil, "the [dashboard] settings section (its listen address)"),
	sectionRoute("otel", nil, "the OTel exporter settings section (where telemetry and prompt content are sent)"),
	sectionRoute("secrets", nil, "the secrets scrubbing settings section"),
	sectionRoute("intelligence", nil, "the [intelligence] settings section (the summary model's key variable)"),
	sectionRoute("messages", nil, "the [messages] settings section (read receipts sent to the organization)"),
	sectionRoute("browser", nil, "the [browser] settings section (the stored capture ceiling)"),
	sectionRoute("process", sectionMembersBody("CaptureBodies", "ListenAddr", "AllowNonLoopback", "TokenPath"), "the process capture section's network body capture or ETW listener"),
	// E-24 (ruling D29): observer.db_path joined the D19 family; the
	// [observer] section writes it as the DBPath member.
	sectionRoute("observer", sectionMembersBody("DBPath"), "the [observer] settings section's database path"),
	// The dedicated editors of confirm-tier keys (R-B01's route sweep): the
	// SSH profiles editor ([terminal.ssh] enabled and profiles), the update
	// auto-apply switch and the pricing table (what budgets are measured in).
	{path: "/api/terminal/ssh/profiles", desc: "the SSH terminal profiles editor"},
	{path: "/api/update/auto-apply", desc: "the update auto-apply switch"},
	{path: "/api/config/pricing", desc: "the model pricing table, which budgets and cost limits are measured in"},
	{path: "/api/obs/admission/policy", desc: "the admission policy editor (what an app's requests are checked against, and whether they are blocked)"},
	{path: "/api/obs/egress/policy", desc: "the egress policy editor (where an app's model requests are routed)"},
	{path: "/api/obs/alerts/slack", desc: "the Slack alert webhook, where alert data is sent off this machine"},
	{path: "/api/obs/alerts/pagerduty", desc: "the PagerDuty routing key, where alert data is sent off this machine"},
	// U149b: the usage telemetry card's writes (telemetry_dashboard.go,
	// telemetry_dashboard_ops.go). Their CLI verbs are rows of
	// selfApprovalVerbs (T18.3) and `config set telemetry.enabled` is a
	// sensitive key, but the routes refused an agent only where the
	// terminal host can name the caller (the card's person wrapper), so curl
	// to a route was an easier way to change the person's telemetry choice.
	// The link read (GET /api/telemetry/link) stays open: each write is its
	// own row, never a prefix.
	{path: "/api/telemetry/enable", desc: "the usage telemetry switch (turns the sending loop on)"},
	{path: "/api/telemetry/disable", desc: "the usage telemetry switch (turns the sending loop off)"},
	{path: "/api/telemetry/consent", desc: "the usage telemetry consent tier (the developer's consent)"},
	{path: "/api/telemetry/register", desc: "the registration of this install with a self-hosted telemetry reporter"},
	{path: "/api/telemetry/reset-id", desc: "the usage telemetry install id rotation"},
	{path: "/api/telemetry/delete", desc: "the deletion of what the telemetry server holds for this machine"},
	// The notice record (TEL-S1, GRD-5): it says the person was shown the
	// telemetry notice, and a waiting daemon starts sending on it; the route
	// refuses an AI agent's process. The notice read (GET
	// /api/telemetry/notice) stays open.
	{path: "/api/telemetry/notice/shown", desc: "the telemetry notice record, which says the person was shown the notice and lets a waiting daemon start sending"},
	{path: "/api/telemetry/link/new", desc: "the link code that links this machine with the developer's other machines"},
	{path: "/api/telemetry/link/join", desc: "joining this machine to the developer's linked machines"},
	{path: "/api/telemetry/link/leave", desc: "unlinking this machine from the developer's linked machines"},
	{path: "/api/telemetry/link/remove", desc: "removing a machine from the developer's linked machines"},
	// T27: the view token writes (the list, GET /api/telemetry/view-token,
	// stays open like the link read).
	{path: "/api/telemetry/view-token/create", desc: "a view token that opens the developer's own usage telemetry in a browser"},
	{path: "/api/telemetry/view-token/revoke", desc: "revoking the developer's usage telemetry view tokens"},
	// The nudge scan is a read unless it applies, as its verb (--apply).
	{path: "/api/telemetry/nudge-scan", body: func(cmd *Command) bool { return bodyMemberLowers(cmd, "apply", jsonTrueOrOdd) }, desc: "the prompt-pattern suggestions saved to this machine's local rules (apply)"},
}

// sectionMembersBody matches a section save whose body carries any of the
// named members (at any depth, in any case, as encoding/json reads them), or
// a body the matcher cannot read.
func sectionMembersBody(members ...string) func(cmd *Command) bool {
	anyValue := func(*jsonNode) bool { return true }
	return func(cmd *Command) bool {
		for _, m := range members {
			if bodyMemberLowers(cmd, m, anyValue) {
				return true
			}
		}
		return false
	}
}

// sectionRoute is a /api/config/section/<name> row (and its dotted
// /api/config/section/<name>.<sub> form). A nil body matches every write.
func sectionRoute(name string, body func(cmd *Command) bool, desc string) guardGrantRoute {
	return guardGrantRoute{path: "/api/config/section/" + name, dotted: true, body: body, desc: desc}
}

// routingEgressSectionBody: a [routing] section save whose body carries the
// privacy rules, the path classes those rules select by, or the local
// upstreams (a SetPrivacyRules, SetPathClasses or SetLocalUpstreams member at
// any depth, in any case; the server reads the exact name, so this matches
// more than it needs to), or a body the matcher cannot read.
func routingEgressSectionBody(cmd *Command) bool {
	anyValue := func(*jsonNode) bool { return true }
	for _, key := range []string{"SetPrivacyRules", "SetPathClasses", "SetLocalUpstreams"} {
		if bodyMemberLowers(cmd, key, anyValue) {
			return true
		}
	}
	return false
}

// guardConfigKey finds a self-lowering key path (selfLoweringSections, a D19
// family or a sensitive leaf) named as a key in a config keys request body
// ({"patches":[{"key":"security.x",...}]}): the "key" field's value, not any
// text that mentions the word (lane sec-gate3 milestone 2b; R-B07).
var guardConfigKey = regexp.MustCompile(selfLoweringKeyText())

// securityComponentList finds a security component id, or one of the
// exact ids in also, in a JSON list field of a components request body:
// the field name, then the list up to its closing bracket.
func securityComponentList(field string, also ...string) *regexp.Regexp {
	ids := `security(?:\.[a-z0-9_.-]*)?`
	for _, id := range also {
		ids += `|` + regexp.QuoteMeta(id)
	}
	return regexp.MustCompile(`(?i)\\?["']?` + field + `\\?["']?\s*:\s*\[[^\]]*\\?["']\s*(?:` + ids + `)\s*\\?["']`)
}

var (
	// componentRemoveList also names what the security tree requires: its
	// removal cascades to the security module (audit finding 1).
	componentRemoveList   = securityComponentList("remove", securityTreeRequires...)
	componentTeardownList = securityComponentList("ids")
	// componentSetBase reads a set_base field's value (quoted or escaped);
	// componentReset finds a reset field set true. Both are the text
	// fallback behind the decoded body.
	componentSetBase = regexp.MustCompile(`(?i)\\?["']?set_base\\?["']?\s*:\s*\\?["']([^"'\\]*)\\?["']`)
	componentReset   = regexp.MustCompile(`(?i)\\?["']?reset\\?["']?\s*:\s*true\b`)
)

// bodyMatches reports whether a request's readable body texts match re, or
// its body is unreadable.
func bodyMatches(cmd *Command, re *regexp.Regexp) bool {
	if bodyUnreadable(cmd) {
		return true
	}
	for _, text := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
		if text != "" && re.MatchString(text) {
			return true
		}
	}
	return false
}

// The body rows below judge the DECODED JSON body first (requestJSONBody,
// lane sec-gate4 audit finding 2: a \u escape in a value or a key, a key
// in another case, a duplicate key), at any depth and every occurrence, an
// undecodable body counting as one that names what the row guards; the
// text regexes over the command line, heredoc and payload stay as a second
// reading for a body the matcher does not see as such.

// guardConfigKeyBody: a config keys request that names a [guard] or
// [security] key.
func guardConfigKeyBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "key", jsonStringJudged(selfLoweringConfigKey)) || bodyMatches(cmd, guardConfigKey)
}

// terminalLaunchSectionBody: a [terminal] section save whose body carries
// the launch policy (a "launch" member at any depth, in any case, as the
// server's decoder reads it), or a body the matcher cannot read.
func terminalLaunchSectionBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "launch", func(*jsonNode) bool { return true })
}

// componentRemoveBody: a component change whose remove list names a
// security component or one the security tree requires.
func componentRemoveBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "remove", jsonListNames(lowersSecurityOnRemove)) || bodyMatches(cmd, componentRemoveList)
}

// updateRollbackBody: an update apply whose body asks for a rollback
// (any occurrence of rollback true, or neither a boolean nor null, as the
// server's decoder may read it), or a body the matcher cannot read (fail
// closed).
func updateRollbackBody(cmd *Command) bool {
	n, st := requestJSONBody(cmd)
	switch st {
	case bodyUndecodable:
		return true
	case bodyNone:
		return false
	}
	for _, v := range n.members("rollback") {
		if jsonTrueOrOdd(v) {
			return true
		}
	}
	return false
}

// componentTeardownBody: a teardown whose ids name a security component,
// unless its body decodes to an object whose top-level dry_run is true,
// every occurrence of it (it only previews, like the CLI's --dry-run; lane
// sec-gate4 milestone 2c). A "dry_run":true anywhere else, a header, a
// nested field, or a duplicate key the server reads as false, never
// allows (audit finding 1).
func componentTeardownBody(cmd *Command) bool {
	if bodyTopLevelTrue(cmd, "dry_run") {
		return false
	}
	return bodyMemberLowers(cmd, "ids", jsonListNames(isSecurityComponent)) || bodyMatches(cmd, componentTeardownList)
}

// hooksComponentIDs is the text form of isHooksComponent.
const hooksComponentIDs = `integration\.hooks(?:\.[a-z0-9_.-]*)?|adapter\.[a-z0-9_.-]+`

var (
	hooksComponentRemoveList   = componentListText("remove", hooksComponentIDs)
	hooksComponentTeardownList = componentListText("ids", hooksComponentIDs)
	// setupUndoText is the text fallback for an undo set true.
	setupUndoText = regexp.MustCompile(`(?i)\\?["']?undo\\?["']?\s*:\s*true\b`)
)

// componentListText finds one of ids (a regexp alternation) in a JSON list
// field of a components request body, as securityComponentList does.
func componentListText(field, ids string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)\\?["']?` + field + `\\?["']?\s*:\s*\[[^\]]*\\?["']\s*(?:` + ids + `)\s*\\?["']`)
}

// hooksComponentRemoveBody: a component change whose remove list names the
// hook registration or an adapter (an unreadable body counts).
func hooksComponentRemoveBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "remove", jsonListNames(isHooksComponent)) || bodyMatches(cmd, hooksComponentRemoveList)
}

// hooksComponentTeardownBody: a teardown whose ids name the hook
// registration or an adapter, unless its top-level dry_run is true (the
// componentTeardownBody rule).
func hooksComponentTeardownBody(cmd *Command) bool {
	if bodyTopLevelTrue(cmd, "dry_run") {
		return false
	}
	return bodyMemberLowers(cmd, "ids", jsonListNames(isHooksComponent)) || bodyMatches(cmd, hooksComponentTeardownList)
}

// setupHooksUndoBody: a setup wizard hooks request whose undo is true (or
// neither a boolean nor null, at any depth), unless its top-level dry_run
// is true, which only reports (setup_wizard.go wizardRemove). An
// unreadable body counts.
func setupHooksUndoBody(cmd *Command) bool {
	if bodyTopLevelTrue(cmd, "dry_run") {
		return false
	}
	return bodyMemberLowers(cmd, "undo", jsonTrueOrOdd) || bodyMatches(cmd, setupUndoText)
}

// observerHooksSectionBody: an [observer] section save whose body carries
// the hook settings (a "hooks" member at any depth, in any case, as the
// server's decoder reads it), or a body the matcher cannot read.
func observerHooksSectionBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "hooks", func(*jsonNode) bool { return true })
}

// componentSetBaseBody: a component change whose set_base selects a base
// that does not keep the security module on (an unreadable body counts).
func componentSetBaseBody(cmd *Command) bool {
	if bodyMemberLowers(cmd, "set_base", jsonStringJudged(func(b string) bool { return !keepsSecurityBase(b) })) || bodyUnreadable(cmd) {
		return true
	}
	for _, text := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
		for _, m := range componentSetBase.FindAllStringSubmatch(text, -1) {
			if !keepsSecurityBase(m[1]) {
				return true
			}
		}
	}
	return false
}

// componentResetBody: a component change that resets the selection (an
// unreadable body counts).
func componentResetBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "reset", jsonTrueOrOdd) || bodyMatches(cmd, componentReset)
}

// httpWriteMethods are the methods that create or change a resource. A
// DELETE on these routes revokes, which never loosens the guard.
var httpWriteMethods = setOf("POST", "PUT", "PATCH")

// httpClientMethod reads the request method of an HTTP client unit: an
// explicit method option, or the method a body implies. ok is false for a
// unit that is not a known HTTP client. A method the reader cannot see (a
// curl config file or an --expand-request variable, a wget startup file, a
// PowerShell splat or default parameter value) counts as a write
// (SELFAPPR-BODY-1). A bare `curl` on a PowerShell line (psBareCurl) is
// read both as Invoke-WebRequest and as curl.exe reads its options; it
// writes when either reading writes (SELFAPPR-BODY-4).
func httpClientMethod(cmd *Command) (string, bool) {
	switch cmd.Base {
	case "curl":
		return curlMethod(cmd), true
	case "wget":
		return wgetMethod(cmd), true
	case "invoke-webrequest", "invoke-restmethod":
		m := psWebMethod(cmd)
		if psBareCurl(cmd) && !httpWriteMethods[m] {
			if cm := curlMethod(cmd); httpWriteMethods[cm] {
				return cm, true
			}
		}
		return m, true
	case "http", "https", "xh", "xhs":
		for _, p := range cmd.Positionals() {
			if up := strings.ToUpper(p); httpWriteMethods[up] || up == "GET" || up == "DELETE" {
				return up, true
			}
			if httpieDataItem(p) {
				return "POST", true
			}
		}
		if httpieSendsData(cmd) {
			return "POST", true
		}
		return "GET", true
	}
	return "", false
}

// curlMethod reads a curl unit's method, walking its options as curl does
// (curlOptions: a short cluster such as `-sd` or `-sXPUT`, `--name=value`,
// the --expand- prefix, an abbreviated long name). A config file (-K,
// --config, or one the unit's environment points at, curlEnvConfig) may set
// any method and an --expand-request may expand a variable into one, so
// they count as a write; else the last -X/--request wins unless an earlier
// one writes (curl --next gives each URL its own); else -G is GET, -T is
// PUT, a body option is POST, and nothing is GET.
func curlMethod(cmd *Command) string {
	if curlEnvConfig(cmd) {
		return "POST"
	}
	opts := curlOptions(cmd)
	var methods []string
	get, put, post := false, false, false
	for _, o := range opts {
		switch {
		case o.name == "config":
			return "POST"
		case o.name == "request":
			if o.expand && strings.Contains(o.val, "{{") {
				return "POST"
			}
			if o.hasVal {
				methods = append(methods, strings.ToUpper(o.val))
			}
		case o.name == "get":
			get = true
		case o.name == "upload-file":
			put = true
		case curlTextBodyOptions[o.name] || curlEncodedBodyOptions[o.name]:
			post = true
		}
	}
	for _, m := range methods {
		if httpWriteMethods[m] {
			return m
		}
	}
	switch {
	case len(methods) > 0:
		return methods[len(methods)-1]
	case get:
		return "GET"
	case put:
		return "PUT"
	case post:
		return "POST"
	}
	return "GET"
}

// psWebMethod reads the method of an Invoke-WebRequest / Invoke-RestMethod
// unit (PSRULES lane). PowerShell binds a parameter by any unambiguous
// prefix (-Me, -Meth), takes an inline value (-Method:Post) and, in
// PowerShell 7, a -CustomMethod. A value the reader cannot know (a
// variable or an expression, or no method named on a unit whose splat or
// $PSDefaultParameterValues may hold one) counts as a write, so an
// unreadable method never allows what a spelled-out POST would deny. No
// method is GET, as in PowerShell (a -Body alone does not change it).
func psWebMethod(cmd *Command) string {
	args := cmd.Args()
	for i := 0; i < len(args); i++ {
		name, inline, hasInline := strings.Cut(args[i], ":")
		if !psParamMatches(name, "method", 2) && !psParamMatches(name, "custommethod", 2) {
			continue
		}
		v := inline
		if !hasInline {
			if i+1 >= len(args) {
				return "POST"
			}
			v = args[i+1]
		}
		if v == "" || strings.ContainsAny(v[:1], "$(@") {
			return "POST"
		}
		return strings.ToUpper(v)
	}
	// A splat or a $PSDefaultParameterValues entry on the line may carry
	// the method (SELFAPPR-BODY-1).
	if psSplatted(cmd) || psDefaultsOnLine(cmd) {
		return "POST"
	}
	return "GET"
}

// urlSpelling is a set of the ways a client reads what follows a URL's
// scheme beyond the two slashes every client takes (SELFAPPR-BODY-3), and
// the URL it builds from an operand with no scheme (SELFAPPR-BODY-4). Each
// was run against a listener on 127.0.0.1 on 2026-12-08: curl 8.5.0 (as a
// URL and as a proxy), git 2.43 (through libcurl), node 22's fetch, and xh
// 0.26.3 (its construct_url, and the url crate it parses with); wget
// 1.21.4, HTTPie 3.2.4 and Python's urllib reach the listener only through
// `scheme://`, or, for HTTPie, through the URL it builds.
type urlSpelling uint8

const (
	// spellCurl is curl's URL parser (lib/urlapi.c): one to three slashes
	// after the scheme, so `http:/h` and `http:///h` are `http://h`. None
	// or four is an error, and a backslash is not a slash. It holds for
	// every scheme curl knows but file (urlSchemeSpellings): dict, gopher,
	// ftp and telnet were run, and the -x proxy option, socks5 included.
	spellCurl urlSpelling = 1 << iota
	// spellWHATWG is the WHATWG URL Standard (fetch in node, deno and bun):
	// any run of '/' and '\' after a special scheme, none included, and a
	// '\' before the query is a '/' (`http://h\api\x` is `/api/x`).
	spellWHATWG
	// spellSep: the client hands a URL to the parsers above only when the
	// text holds "://". xh puts its default scheme in front of any other
	// text (so `http:/h` goes to a host named `http`), and git picks its
	// transport by the text before "://" (`git ls-remote http:/h` runs ssh
	// to a host named `http`); `git ls-remote http:///h` reaches h.
	spellSep
	// spellGlob: the client expands `{a,b}` sets and `[x-y]` ranges in a
	// URL before it reads it (curl unless -g; curlglob.go). urlReadings
	// does not read it; globURLs does, at the call sites that hold the
	// line's budget.
	spellGlob
	// spellXhBuild: xh's construct_url (src/cli.rs) builds the URL from its
	// operand before the url crate parses it: a leading `://` becomes its
	// default scheme (`http://`, `https://` for xhs), a leading `:` becomes
	// `http://localhost` in front of the text, and text that does not match
	// `[a-zA-Z0-9]://.+` gets `http://` in front, which the WHATWG reading
	// then takes past any run of slashes and backslashes (`//127.0.0.1/x`,
	// `\\127.0.0.1\x`). clientURLText builds it; urlReadings does not.
	spellXhBuild
	// spellHTTPieBuild: HTTPie's _process_url (httpie/cli/argparser.py)
	// drops a leading `://`, and text that does not start with a scheme
	// gets `http://` in front, the `:port/path` shorthand becoming
	// `http://localhost:port/path`; requests then reads the result as
	// written (HTTPie 3.2.4 refuses `//h`, `/h` and `\\h`).
	spellHTTPieBuild
)

// urlSpellings gives the spellings each client takes, by canonical
// command name. A client with no row (wget, ssh, rsync) reads a URL only
// as written. The PowerShell cmdlets parse with .NET's System.Uri, which
// reads `\` as `/` in an http URL and trims the spaces around the text;
// it was not run here, so they take the WHATWG reading with the
// Standard's own clean-up (urlReadings), the nearest reading run here. It
// is not known to accept everything System.Uri does.
var urlSpellings = map[string]urlSpelling{
	"curl":              spellCurl | spellGlob,
	"git":               spellCurl | spellSep,
	"xh":                spellWHATWG | spellSep | spellXhBuild,
	"xhs":               spellWHATWG | spellSep | spellXhBuild,
	"http":              spellHTTPieBuild,
	"https":             spellHTTPieBuild,
	"invoke-webrequest": spellWHATWG,
	"invoke-restmethod": spellWHATWG,
	"iwr":               spellWHATWG,
	"irm":               spellWHATWG,
}

// urlSchemeSpellings gives, by scheme, the spellings that read past its
// slashes: curl's for every scheme curl speaks or proxies through but
// file (which names no host), the WHATWG reading for the Standard's
// special schemes only. A scheme with no row is read as written.
var urlSchemeSpellings = func() map[string]urlSpelling {
	m := map[string]urlSpelling{}
	for _, s := range []string{
		"dict", "ftps", "gopher", "gophers", "imap", "imaps", "ldap", "ldaps", "mqtt", "mqtts",
		"pop3", "pop3s", "rtmp", "rtmpe", "rtmps", "rtmpt", "rtmpte", "rtmpts", "rtsp", "scp", "sftp", "smb", "smbs",
		"smtp", "smtps", "socks4", "socks4a", "socks5", "socks5h", "telnet", "tftp",
	} {
		m[s] = spellCurl
	}
	for _, s := range []string{"ftp", "http", "https", "ws", "wss"} {
		m[s] = spellCurl | spellWHATWG
	}
	return m
}()

// anyURLSpelling reads a URL as every client may, for text whose client
// is not known (an inline program, a routeDecided prefix, a tool call's
// URL).
const anyURLSpelling = spellCurl | spellWHATWG

// clientURLSpelling returns the URL spellings a client unit takes
// (urlSpellings). A bare `curl` in PowerShell is Invoke-WebRequest in
// Windows PowerShell 5.1 and curl.exe in PowerShell 7, so it takes both.
func clientURLSpelling(cmd *Command) urlSpelling {
	sp := urlSpellings[cmd.Base]
	if psBareCurl(cmd) {
		sp |= urlSpellings["curl"]
	}
	if sp&spellGlob != 0 && !curlGlobsOn(cmd) {
		sp &^= spellGlob
	}
	return sp
}

// psBareCurl reports a bare `curl` on a PowerShell line: Invoke-WebRequest
// in Windows PowerShell 5.1 and curl.exe in PowerShell 7, so the unit is
// read as both (its URL spellings, clientURLSpelling; its method,
// httpClientMethod; the URLs curl reads beyond its arguments, hiddenURLs).
func psBareCurl(cmd *Command) bool {
	return cmd.Dialect == DialectPowerShell && len(cmd.Argv) > 0 && canonicalBase(cmd.Argv[0], DialectPosix) == "curl"
}

// urlReadings returns a URL as written and as each spelling in sp reads it
// (those its scheme takes, urlSchemeSpellings, in any case), rewritten to
// `scheme://` and the rest, the form urlPath, urlHostCandidates and urlHost
// split; each reading once, the text as written first. A text with no
// scheme a spelling reads has one reading. The case of the text is kept;
// a caller that compares a reading lowercases the text first. The WHATWG
// reading first cleans the text as the Standard's parser does
// (whatwgClean: ` http://h/x`, `http://h/pol<TAB>icy`), and reads its
// scheme from the cleaned text. The URL a client builds from an operand
// with no scheme is clientURLReadings's, not this one's.
func urlReadings(lu string, sp urlSpelling) []string {
	out := []string{lu}
	add := func(r string) {
		for _, o := range out {
			if o == r {
				return
			}
		}
		out = append(out, r)
	}
	if sp&spellWHATWG != 0 {
		if c := whatwgClean(lu); c != lu {
			for _, r := range urlSchemeReadings(c, sp&(spellWHATWG|spellSep)) {
				add(r)
			}
		}
	}
	for _, r := range urlSchemeReadings(lu, sp) {
		add(r)
	}
	return out
}

// urlSchemeReadings is urlReadings's reading of the text after a scheme,
// the text as written first.
func urlSchemeReadings(lu string, sp urlSpelling) []string {
	out := []string{lu}
	i := strings.IndexByte(lu, ':')
	if i <= 0 {
		return out
	}
	scheme := lu[:i+1]
	sp = sp&urlSchemeSpellings[strings.ToLower(lu[:i])] | sp&spellSep
	if sp&(spellCurl|spellWHATWG) == 0 || sp&spellSep != 0 && !strings.Contains(lu, "://") {
		return out
	}
	rest := lu[len(scheme):]
	add := func(r string) {
		for _, o := range out {
			if o == r {
				return
			}
		}
		out = append(out, r)
	}
	if sp&spellCurl != 0 {
		if n := len(rest) - len(strings.TrimLeft(rest, "/")); n >= 1 && n <= 3 {
			add(scheme + "//" + rest[n:])
		}
	}
	if sp&spellWHATWG != 0 {
		r := strings.TrimLeft(rest, `/\`)
		end := strings.IndexAny(r, "?#")
		if end < 0 {
			end = len(r)
		}
		add(scheme + "//" + strings.ReplaceAll(r[:end], `\`, "/") + r[end:])
	}
	return out
}

// whatwgClean returns text as the WHATWG URL parser first cleans it:
// the C0 controls and spaces around it removed, and every tab, line feed
// and carriage return in it removed (URL Standard, basic URL parser, the
// first two steps). The url crate xh parses with and node's fetch do both
// (SELFAPPR-BODY-4).
func whatwgClean(s string) string {
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	if strings.ContainsAny(s, "\t\n\r") {
		s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	}
	return s
}

// xhSchemeText is the test xh's construct_url makes for a URL that already
// carries a scheme: text matching it is parsed as written.
var xhSchemeText = regexp.MustCompile(`[a-zA-Z0-9]://.+`)

// httpieSchemeText is HTTPie's URL_SCHEME_RE on a lowercased text.
var httpieSchemeText = regexp.MustCompile(`^[a-z][a-z0-9.+-]*://`)

// clientURLText returns the URL a client that builds one from its operand
// (spellXhBuild, spellHTTPieBuild) makes of a lowercased operand when that
// is not the text as written, and the spellings the client then reads it
// with. The scheme it puts in front is http, the default of xh and of
// HTTPie's http; xhs and https put https there, which names the same host
// and path.
func clientURLText(lu string, sp urlSpelling) (string, urlSpelling, bool) {
	switch {
	case sp&spellXhBuild != 0:
		switch {
		case strings.HasPrefix(lu, "://"):
			return "http://" + lu[3:], spellWHATWG, true
		case strings.HasPrefix(lu, ":"):
			return "http://localhost" + lu, spellWHATWG, true
		case !xhSchemeText.MatchString(lu):
			return "http://" + lu, spellWHATWG, true
		}
	case sp&spellHTTPieBuild != 0:
		t := strings.TrimPrefix(lu, "://")
		switch {
		case httpieSchemeText.MatchString(t):
			return t, 0, t != lu
		case strings.HasPrefix(t, ":") && !strings.HasPrefix(t, "::"):
			// `^:(?!:)(\d*)(/?.*)$`: localhost, the port when given, then
			// the rest as written.
			n := 1
			for n < len(t) && t[n] >= '0' && t[n] <= '9' {
				n++
			}
			host := "http://localhost"
			if n > 1 {
				host += t[:n]
			}
			return host + t[n:], 0, true
		default:
			return "http://" + t, 0, true
		}
	}
	return lu, 0, false
}

// clientURLReadings is urlReadings of a URL operand and of the URL the
// client builds from it (clientURLText), each reading once. Only a text
// the client takes as its URL goes through it: an xh request item
// (`Accept:application/json`) is not one, and the network reader's
// every-argument scan reads with urlReadings alone.
func clientURLReadings(lu string, sp urlSpelling) []string {
	out := urlReadings(lu, sp)
	if t, tsp, ok := clientURLText(lu, sp); ok {
		for _, r := range urlReadings(t, tsp) {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// urlReadingsOf is clientURLReadings over each of texts, each reading once.
func urlReadingsOf(texts []string, sp urlSpelling) []string {
	if len(texts) == 1 {
		return clientURLReadings(texts[0], sp)
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range texts {
		for _, r := range clientURLReadings(t, sp) {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// hasHTTPScheme reports a lowercased text starting with `http:` or
// `https:`, however many slashes follow (urlReadings).
func hasHTTPScheme(lu string) bool {
	return strings.HasPrefix(lu, "http:") || strings.HasPrefix(lu, "https:")
}

// urlPath returns the path of a URL argument (scheme and host removed,
// query and fragment cut) in the form the dashboard's ServeMux routes on:
// percent-decoded once, cleaned (dot segments resolved, repeated slashes
// collapsed, the trailing slash dropped) and lowercased (audit finding
// N5-A2: `%61llow`, `//allow`, which the mux answers with a redirect a
// client follows with its method and body, and `./` spellings all reach
// the handler a raw comparison missed). ok is false when the path does not
// percent-decode; a caller treats that as a match (fail closed), since the
// path cannot be told apart from a guarded route.
func urlPath(u string) (p string, ok bool) {
	lu := strings.ToLower(u)
	rest := strings.TrimPrefix(strings.TrimPrefix(lu, "https://"), "http://")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return "", true
	}
	p = rest[i:]
	if j := strings.IndexAny(p, "?#"); j >= 0 {
		p = p[:j]
	}
	dec, err := url.PathUnescape(p)
	if err != nil {
		return p, false
	}
	return strings.TrimRight(path.Clean(strings.ToLower(dec)), "/"), true
}

// loopbackURLHost reports whether a lowercased http(s) URL names a host
// the local dashboard answers on (loopbackHost), under every reading of its
// authority a client may take (urlHostCandidates).
func loopbackURLHost(u string) bool {
	for _, h := range urlHostCandidates(u) {
		if loopbackHost(h) {
			return true
		}
	}
	return false
}

// urlHostCandidates returns the host of a lowercased URL (scheme optional)
// under each reading a client may take, port and brackets kept for
// loopbackHost to strip: the userinfo ending at the first '@' and at the
// last one (clients disagree; `http://a@b@127.0.0.1/` is 127.0.0.1 to
// most), each also percent-decoded (a WHATWG parser decodes
// `%31%32%37.0.0.1`).
func urlHostCandidates(u string) []string {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	auths := []string{rest}
	if first, last := strings.IndexByte(rest, '@'), strings.LastIndexByte(rest, '@'); first >= 0 {
		auths = []string{rest[first+1:]}
		if last != first {
			auths = append(auths, rest[last+1:])
		}
	}
	var out []string
	for _, a := range auths {
		out = append(out, a)
		if strings.Contains(a, "%") {
			if dec, err := url.PathUnescape(a); err == nil && dec != a {
				out = append(out, strings.ToLower(dec))
			}
		}
	}
	return out
}

// splitHostPort strips a port and IPv6 brackets from host[:port]. ok is
// false for a bracketed host with no closing bracket.
func splitHostPort(hp string) (host string, bracketed, ok bool) {
	if strings.HasPrefix(hp, "[") {
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return hp, true, false
		}
		return hp[1:end], true, true
	}
	if i := strings.IndexByte(hp, ':'); i >= 0 {
		hp = hp[:i]
	}
	return hp, false, true
}

// loopbackHostRow is one row of the loopback host table: the first row
// whose test holds answers.
type loopbackHostRow struct {
	// why names the row for a reader of the table.
	why string
	// test reports whether the row decides the host (already lowercased,
	// port and brackets stripped, one trailing dot removed).
	test func(h string, bracketed bool) bool
	// loopback is the row's answer.
	loopback bool
}

// loopbackHostRows decide whether a URL host names this machine for the
// dashboard's route rules (R-165, R-167, R-168; sweep finding UI-1). The
// dashboard accepts a request whose Host is loopback by net.ParseIP, which
// reads an IPv4-mapped IPv6 literal (`[::ffff:127.0.0.1]`, `[::ffff:7f00:1]`)
// as loopback, and the client may dial an inet_aton spelling
// (`2130706433`, `0x7f.1`) with a loopback Host header. The rows read the
// host as ipclass does (ipclass.ParseHostIP: inet_aton forms, brackets,
// zone ids), unmap it (ipclass.Detail), and fail closed where clients and
// resolvers disagree. Deny-biased: a false "loopback" only matters when the
// path is also a guarded route.
var loopbackHostRows = []loopbackHostRow{
	{why: "no host", test: func(h string, _ bool) bool { return h == "" }, loopback: false},
	{
		// IDNA folds full-width and other compatibility forms onto ASCII
		// (`ｌｏｃａｌｈｏｓｔ`, `127。0。0。1`), which this table does not
		// reimplement.
		why: "a non-ASCII host fails closed",
		test: func(h string, _ bool) bool {
			for i := 0; i < len(h); i++ {
				if h[i] >= 0x80 {
					return true
				}
			}
			return false
		},
		loopback: true,
	},
	{
		// curl and the browsers resolve every name under .localhost to the
		// loopback address themselves (RFC 6761).
		why:      "localhost and *.localhost",
		test:     func(h string, _ bool) bool { return h == "localhost" || strings.HasSuffix(h, ".localhost") },
		loopback: true,
	},
	{
		why: "an IP literal that is loopback or unspecified (any inet_aton or IPv6 spelling, mapped or embedded IPv4 unwrapped)",
		test: func(h string, _ bool) bool {
			ip, ok := ipclass.ParseHostIP(h)
			if !ok {
				return false
			}
			k := ipclass.Detail(ip)
			return k == ipclass.KindLoopback || k == ipclass.KindUnspecified
		},
		loopback: true,
	},
	{
		// A bracketed host is an IPv6 literal by construction; one this
		// reader cannot parse is one a client may still parse its own way.
		why: "a bracketed literal that does not parse fails closed",
		test: func(h string, bracketed bool) bool {
			_, ok := ipclass.ParseHostIP(h)
			return bracketed && !ok
		},
		loopback: true,
	},
	{
		// `3232235777`, `0300.0250.1.1`, `1.2.3.4.5`: readers differ on
		// octal, hex and short forms (and Windows, glibc and curl's own
		// parser disagree), so only a plain dotted quad is trusted to mean
		// the address it spells.
		why:      "a numeric host that is not a plain dotted quad fails closed",
		test:     func(h string, _ bool) bool { return numericHost(h) && !plainDottedQuad(h) },
		loopback: true,
	},
}

// loopbackHost classifies one host[:port] by loopbackHostRows (one
// trailing dot removed first: `localhost.` and `127.0.0.1.` are the same
// hosts). Anything no row decides is not loopback.
func loopbackHost(hostport string) bool {
	h, bracketed, ok := splitHostPort(strings.ToLower(strings.TrimSpace(hostport)))
	if !ok {
		return true // an unclosed bracket: fail closed
	}
	h = strings.TrimSuffix(h, ".")
	for _, row := range loopbackHostRows {
		if row.test(h, bracketed) {
			return row.loopback
		}
	}
	return false
}

// numericHost reports a host every dot-separated label of which reads as a
// number to inet_aton (decimal digits, or a 0x hex form).
func numericHost(h string) bool {
	if h == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || label[0] < '0' || label[0] > '9' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == 'x') {
				return false
			}
		}
	}
	return true
}

// plainDottedQuad reports four decimal labels of at most three digits, no
// leading zero, each at most 255: the one numeric spelling every reader
// agrees on.
func plainDottedQuad(h string) bool {
	labels := strings.Split(h, ".")
	if len(labels) != 4 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 3 || (len(l) > 1 && l[0] == '0') {
			return false
		}
		n, err := strconv.Atoi(l)
		if err != nil || n > 255 {
			return false
		}
	}
	return true
}

// hostHeaderText finds a Host header set on a command line in any client's
// spelling: curl -H 'Host: x' (and the attached -HHost: x), wget
// --header='Host: x', HTTPie's Host:x item, PowerShell's -Headers
// @{Host='x'}. It captures the value.
var hostHeaderText = regexp.MustCompile(`(?i)(?:^|[\s'"{;,@(=]|-h)host\s*[:=]\s*['"]?\s*([^\s'",;}]+)`)

// loopbackTargetForced reports whether an HTTP client unit sends whatever
// URL it names to this machine's dashboard, so every URL it names counts as
// a loopback target: a loopback Host header (the dashboard checks only the
// Host, and a name such as localtest.me resolves to 127.0.0.1), a header
// read from a file (unreadable, so it may be one), or curl's --resolve /
// --connect-to pointing a name at a loopback address.
func loopbackTargetForced(cmd *Command) bool {
	for _, m := range hostHeaderText.FindAllStringSubmatch(cmd.Raw, -1) {
		if loopbackHost(strings.Trim(m[1], `'"`)) {
			return true
		}
	}
	if cmd.Base != "curl" {
		return false
	}
	// curlOptions reads the options as curl does: a short cluster
	// (`-sH @f`), `--name=value` and an abbreviated long name (`--reso`).
	for _, o := range curlOptions(cmd) {
		if !o.hasVal {
			continue
		}
		v := o.val
		switch o.name {
		case "-H", "header":
			// A header file, or one built from a variable, may name the Host.
			if strings.HasPrefix(strings.TrimSpace(v), "@") || (o.expand && strings.Contains(v, "{{")) {
				return true
			}
		case "resolve":
			// [+]host:port:addr[,addr]...
			if parts := splitColons(strings.TrimPrefix(v, "+")); len(parts) >= 3 {
				for _, a := range strings.Split(strings.Join(parts[2:], ":"), ",") {
					if loopbackHost(a) {
						return true
					}
				}
			}
		case "connect-to":
			// HOST1:PORT1:HOST2:PORT2; an empty HOST2 keeps the URL's host.
			if parts := splitColons(v); len(parts) >= 3 && parts[2] != "" && loopbackHost(parts[2]) {
				return true
			}
		}
	}
	return false
}

// splitColons splits a colon-separated value, keeping a bracketed IPv6
// literal ([::1]) whole.
func splitColons(v string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 {
				out = append(out, v[start:i])
				start = i + 1
			}
		}
	}
	return append(out, v[start:])
}

// loopbackPath is one loopback URL's path as urlPath reads it; decoded is
// false when the path cannot be told apart from a guarded route (R-165 then
// fails closed): it does not percent-decode, or it holds `{{` (templated),
// which curl fills from a variable (--expand-url) or reads as a URL glob.
type loopbackPath struct {
	path      string
	decoded   bool
	templated bool
	// why, when set, names why the path is unresolved (unresolvedWhy).
	why string
}

// unresolvedWhy names why a path that is not decoded cannot be told apart
// from a guarded route, for a match reason.
func (u loopbackPath) unresolvedWhy() string {
	if u.why != "" {
		return u.why
	}
	if u.templated {
		return "a path holding {{...}}, which curl fills from a variable or reads as a URL glob"
	}
	return "a path that does not percent-decode"
}

// newLoopbackPath reads the path of a lowercased URL (urlPath). For a curl
// URL (curlURL), a path holding `{{` is templated and never decoded; any
// other client sends it as written. The template is looked for in the path
// as written, before dot segments are resolved: curl fills a variable
// (--variable, an imported %ENV or a name@file) before the path is sent,
// so `{{p}}/..` is not a step back from a known segment, and resolving it
// first would read a path the request may never take. A templated path
// keeps its text from the template on, unresolved, after the part before
// it read as urlPath reads a path (templatedPath).
func newLoopbackPath(lu string, curlURL bool) loopbackPath {
	if curlURL {
		if t, ok := templatedPath(lu); ok {
			return loopbackPath{path: t, templated: true}
		}
	}
	p, decoded := urlPath(lu)
	templated := curlURL && strings.Contains(p, "{{")
	return loopbackPath{path: p, decoded: decoded && !templated, templated: templated}
}

// templatedPath is the path of a lowercased URL whose text holds `{{`:
// the part before the first `{{` percent-decoded (when it decodes) with
// its dot segments resolved, then the rest as written. ok is false when the
// path holds no `{{`.
func templatedPath(lu string) (string, bool) {
	rest := strings.TrimPrefix(strings.TrimPrefix(lu, "https://"), "http://")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return "", false
	}
	raw := rest[i:]
	if j := strings.IndexAny(raw, "?#"); j >= 0 {
		raw = raw[:j]
	}
	head, tail, ok := strings.Cut(raw, "{{")
	if !ok {
		return "", false
	}
	if d, err := url.PathUnescape(head); err == nil {
		head = d
	}
	known := path.Clean(head)
	if strings.HasSuffix(head, "/") && known != "/" {
		known += "/"
	}
	return known + "{{" + tail, true
}

// loopbackCandidates reads a URL the reader found outside a unit's own
// arguments (hiddenURLs) the way loopbackURLArgs reads an argument: under
// each reading the client sp takes (urlReadings), a URL with no scheme
// gets http:// (what curl and the PowerShell cmdlets assume), and it
// counts when its host is loopback, or, for a structured candidate under
// loopbackTargetForced, whatever its host.
func loopbackCandidates(u string, forced bool, sp urlSpelling) []loopbackPath {
	lu := strings.ToLower(strings.TrimSpace(u))
	if lu == "" {
		return nil
	}
	var out []loopbackPath
	for _, r := range clientURLReadings(lu, sp) {
		if !strings.HasPrefix(r, "http://") && !strings.HasPrefix(r, "https://") {
			r = "http://" + r
		}
		if forced || loopbackURLHost(r) {
			out = append(out, newLoopbackPath(r, true))
		}
	}
	return out
}

// globbedCandidates is loopbackCandidates over u and every URL a client
// that globs reads it as (globURLs, curl unless -g), with
// globUnresolvedPath when the glob gives more URLs than the guard reads
// and text before it does not decide a foreign route. Only text the client
// reads as a URL goes through it (an operand, a --url value, a config
// file's url), never a body.
func globbedCandidates(u string, forced bool, sp urlSpelling, b *varBudget) []loopbackPath {
	lu := strings.ToLower(strings.TrimSpace(u))
	texts, over := globURLs(b, lu, sp)
	var out []loopbackPath
	if over && !globRouteDecided(lu) {
		out = append(out, globUnresolvedPath)
	}
	for _, t := range texts {
		out = append(out, loopbackCandidates(t, forced, sp)...)
	}
	return out
}

// loopbackWritePaths returns the write method of an HTTP client unit and
// the lowercased paths of every loopback URL it names; no paths when the
// unit is not an HTTP client or its method does not write (R-165 and
// R-168 share it).
func loopbackWritePaths(cmd *Command) (method string, paths []string) {
	method, urls := loopbackWriteURLs(cmd)
	for _, u := range urls {
		paths = append(paths, u.path)
	}
	return method, paths
}

// loopbackWriteURLs is loopbackWritePaths keeping each path's decoded flag.
func loopbackWriteURLs(cmd *Command) (method string, paths []loopbackPath) {
	method, ok := httpClientMethod(cmd)
	if !ok || !httpWriteMethods[method] {
		return "", nil
	}
	return method, loopbackURLArgs(cmd)
}

// loopbackURLArgs returns the path of every loopback URL an HTTP client
// unit's arguments name, the one reading R-165, R-167 and R-168 share. When
// loopbackTargetForced holds, every URL-shaped argument (one carrying a
// scheme, or a positional) is a loopback target whatever host it names.
// Each URL is read as written and as the client reads the slashes after
// its scheme (clientURLSpelling): curl's `http:///127.0.0.1:8820/...` is
// `http://127.0.0.1:8820/...`.
func loopbackURLArgs(cmd *Command) []loopbackPath {
	forced := loopbackTargetForced(cmd)
	sp := clientURLSpelling(cmd)
	curlURL := cmd.Base == "curl" || psBareCurl(cmd)
	var positional, operands map[string]bool
	if forced {
		positional = setOf(cmd.Positionals()...)
	}
	if sp&spellGlob != 0 {
		// curl globs the arguments it reads as URLs (SELFAPPR-BODY-4).
		operands = curlURLOperands(cmd)
	}
	b := lineVarBudget(cmd)
	var paths []loopbackPath
	for _, a := range cmd.Args() {
		la := strings.ToLower(a)
		if _, v, ok := strings.Cut(la, ":"); ok && strings.HasPrefix(la, "-") && (strings.Contains(v, "://") || hasHTTPScheme(v)) {
			// A PowerShell parameter with an inline value: -Uri:http://...
			la = v
		}
		texts := []string{la}
		if operands[a] {
			var over bool
			if texts, over = globURLs(b, la, sp); over && !globRouteDecided(la) {
				paths = append(paths, globUnresolvedPath)
			}
		}
		for _, r := range urlReadingsOf(texts, sp) {
			hasScheme := strings.HasPrefix(r, "http://") || strings.HasPrefix(r, "https://")
			if !hasScheme {
				r = "http://" + r
			}
			switch {
			case forced && (hasScheme || positional[a]):
			case loopbackURLHost(r):
			default:
				continue
			}
			// An --expand-url builds a path holding {{...}} from a
			// variable: the route cannot be told apart from a guarded one
			// (fail closed, SELFAPPR-BODY-1). newLoopbackPath marks it
			// templated.
			paths = append(paths, newLoopbackPath(r, curlURL))
		}
	}
	urls, texts, unresolved := hiddenURLs(cmd, forced)
	paths = append(paths, unresolved...)
	for _, u := range urls {
		paths = append(paths, loopbackCandidates(u, forced, sp)...)
	}
	for _, text := range texts {
		us, over := textURLs(text)
		if over {
			paths = append(paths, nestedURLsUnresolved)
		}
		for _, u := range us {
			paths = append(paths, loopbackCandidates(u, forced, sp)...)
		}
		// A URL with no scheme in free text counts only when its host is
		// loopback (forced or not, a word of a command line is not a URL).
		for _, w := range urlWords(text) {
			paths = append(paths, loopbackCandidates(w, false, sp)...)
		}
	}
	return paths
}

// hiddenURLs returns where an HTTP client unit's URL may be written beyond
// its own arguments (SELFAPPR-BODY-1). urls are URLs as the client builds
// them, read with or without a scheme (loopbackCandidate): each argument
// holding a variable with the values the line assigns put in
// (lineVarURLs: `U=...; curl -X PUT "$U"`, `$u='...'; irm -Uri $u`),
// curl's `--variable name=content` contents, each --expand-url value with
// those variables expanded into it (curlExpandedURLs: a variable may hold
// the whole URL or only its host), a curl `--url=value`, and the url
// settings of a config text curl reads (-K with a heredoc or a
// here-string, or a file written on the line; curlrcSettings). texts are
// command-line text read for any URL-shaped word whose host is loopback:
// every unit of the line when a web cmdlet is splatted or the line sets
// $PSDefaultParameterValues (`$p = @{Uri='...'}; Invoke-RestMethod @p`),
// and when curl reads a config file. unresolved are routes the reader
// cannot tell apart from a guarded one (fail closed on a write): an
// argument whose variable values it could not all try, and an
// --expand-url whose host is still a {{variable}} it cannot fill
// (curlTemplatedHost).
func hiddenURLs(cmd *Command, forced bool) (urls, texts []string, unresolved []loopbackPath) {
	// The line's variables are read once for the unit, by its arguments
	// and its imported curl variables alike (lineVarsFor).
	var lv *lineVars
	vars := func() *lineVars {
		if lv == nil {
			lv = lineVarsFor(cmd)
		}
		return lv
	}
	if argHoldsVariable(cmd) {
		vu, exhausted := unitVarURLs(cmd, forced, vars)
		urls = append(urls, vu...)
		if exhausted {
			unresolved = append(unresolved, loopbackPath{path: "/", why: "an argument built from more shell variable values, or more curl URL glob URLs, than the guard reads"})
		}
	}
	if cmd.Base == "invoke-webrequest" || cmd.Base == "invoke-restmethod" {
		if psSplatted(cmd) || psDefaultsOnLine(cmd) {
			texts = append(texts, lineTexts(cmd)...)
		}
	}
	if cmd.Base != "curl" && !psBareCurl(cmd) {
		return urls, texts, unresolved
	}
	// curl, or a bare `curl` on a PowerShell line, which may be curl.exe
	// (psBareCurl). The URLs curl reads (--url, an --expand-url, a config
	// file's url) are globbed as an operand is (globURLs).
	sp := clientURLSpelling(cmd)
	b := lineVarBudget(cmd)
	addURL := func(u string) {
		gs, over := globURLs(b, u, sp)
		if over && !globRouteDecided(strings.ToLower(u)) {
			unresolved = append(unresolved, globUnresolvedPath)
		}
		urls = append(urls, gs...)
	}
	urls = append(urls, curlVariableContents(cmd)...)
	for _, u := range curlExpandedURLs(cmd, vars) {
		if lp, ok := curlTemplatedHost(u); ok {
			unresolved = append(unresolved, lp)
			continue
		}
		addURL(u)
	}
	for _, o := range curlOptions(cmd) {
		if o.name == "url" && !o.expand && o.hasVal {
			addURL(o.val)
		}
	}
	if curlHasOption(cmd, "config") || curlEnvConfig(cmd) {
		config := append(lineTexts(cmd), cmd.Heredoc)
		config = append(config, cmd.hereStrings...)
		texts = append(texts, config...)
		for _, t := range config {
			for _, st := range curlrcSettings(t) {
				if curlLongName(strings.TrimPrefix(st.name, "expand-")) == "url" {
					addURL(st.val)
				}
			}
		}
	}
	return urls, texts, unresolved
}

// curlTemplatedHost reads an --expand-url value whose host (or scheme) is
// still a {{variable}} the reader could not fill (curlExpandedURLs): curl
// may send it to this machine. Its path, when written out with no
// template, is matched against the guarded routes as usual; otherwise the
// whole route is templated. ok is false when the host is not templated
// under any reading curl gives the slashes after the scheme (urlReadings:
// `http:///{{h}}/x` is `http://{{h}}/x`).
func curlTemplatedHost(u string) (loopbackPath, bool) {
	for _, lu := range urlReadings(strings.ToLower(strings.TrimSpace(u)), spellCurl) {
		rest := lu
		if _, after, ok := strings.Cut(lu, "://"); ok {
			rest = after
		}
		authority, p := rest, ""
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority, p = rest[:i], rest[i:]
		}
		if !strings.Contains(authority, "{{") && !strings.Contains(lu[:len(lu)-len(rest)], "{{") {
			continue
		}
		if strings.HasPrefix(p, "/") && !strings.Contains(p, "{{") {
			return newLoopbackPath("http://h"+p, true), true
		}
		return loopbackPath{path: "/{{...}}", templated: true}, true
	}
	return loopbackPath{}, false
}

// curlExpandedURLs returns each --expand-url value of a curl unit with its
// {{name}} references replaced (curlExpand), the way curl builds the URL
// (docs/cmdline-opts/variable.md). A reference to a variable the reader
// does not see is left as written, so the URL stays templated (fail
// closed).
func curlExpandedURLs(cmd *Command, lineVarsOf func() *lineVars) []string {
	var out []string
	var vars map[string]string
	for _, o := range curlOptions(cmd) {
		if o.name != "url" || !o.expand || !o.hasVal {
			continue
		}
		if vars == nil {
			vars = curlVariables(cmd, lineVarsOf)
		}
		// Past the budget the value stays as written, templated (fail
		// closed).
		v, _ := curlExpand(o.val, vars, lineVarBudget(cmd))
		out = append(out, v)
	}
	return out
}

// curlVariables returns the variables a curl unit sets: each `--variable
// name=content`, and each imported `--variable %NAME` the reader can
// resolve (curlEnvVariable). A variable read from a file is not known.
func curlVariables(cmd *Command, lineVarsOf func() *lineVars) map[string]string {
	vars := map[string]string{}
	for _, o := range curlOptions(cmd) {
		if o.name != "variable" || !o.hasVal {
			continue
		}
		if imp, ok := strings.CutPrefix(o.val, "%"); ok {
			if n, v, ok := curlEnvVariable(cmd, imp, lineVarsOf()); ok {
				vars[n] = v
			}
			continue
		}
		if n, v, ok := strings.Cut(o.val, "="); ok && !strings.ContainsAny(n, "@%") {
			vars[n] = v
		}
	}
	return vars
}

// curlExpand replaces the {{name}} references in an --expand- option's
// value (a function suffix such as {{name:trim}} ignored) with the
// variables' contents; a reference to a variable not in vars is left as
// written. The size is worked out before anything is built, and the bytes
// the expansion adds are charged to the line's budget (varBudget), once
// for each distinct value and variables (varBudget.expands): an expansion
// past what the budget has left is not built, and val comes back as
// written with ok false (round 9, MUST-5: five thousand references to a
// 20 KB variable built 100 MB for each rule). b may be nil (a bound of
// maxLineVarCopy).
func curlExpand(val string, vars map[string]string, b *varBudget) (string, bool) {
	refs := curlVarRef.FindAllStringIndex(val, -1)
	if len(refs) == 0 {
		return val, true
	}
	size := len(val)
	var names []string
	for _, r := range refs {
		name := curlRefName(val[r[0]:r[1]])
		if v, ok := vars[name]; ok {
			size += len(v) - (r[1] - r[0])
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return val, true
	}
	if grow := size - len(val); grow > 0 {
		if b == nil {
			if size > maxLineVarCopy {
				return val, false
			}
		} else if !b.chargeExpand(curlExpandKey(val, names, vars), grow) {
			return val, false
		}
	}
	var sb strings.Builder
	sb.Grow(size)
	at := 0
	for _, r := range refs {
		sb.WriteString(val[at:r[0]])
		if v, ok := vars[curlRefName(val[r[0]:r[1]])]; ok {
			sb.WriteString(v)
		} else {
			sb.WriteString(val[r[0]:r[1]])
		}
		at = r[1]
	}
	sb.WriteString(val[at:])
	return sb.String(), true
}

// curlRefName is the variable name of a curlVarRef match.
func curlRefName(ref string) string {
	name, _, _ := strings.Cut(strings.Trim(ref, "{}"), ":")
	return name
}

// curlExpandKey names one expansion for varBudget.expands: the value and
// the contents of each variable it references.
func curlExpandKey(val string, names []string, vars map[string]string) string {
	slices.Sort(names)
	var sb strings.Builder
	sb.WriteString(val)
	for _, n := range names {
		sb.WriteString("\x00" + n + "\x01" + vars[n])
	}
	return sb.String()
}

// curlEnvVariable resolves an imported curl variable (`--variable %NAME`,
// `%NAME=default`; imp is the text after %): the value NAME has in the
// unit's environment (Command.Env, the last assignment), else the one value
// the line assigns it (lineVars), else the default after `=`. A default
// read from a file (`%NAME@file`), several line values, a name whose
// values the line's expansion could not all enumerate, or no value leave
// it unresolved (ok false).
func curlEnvVariable(cmd *Command, imp string, lv *lineVars) (name, val string, ok bool) {
	name = imp
	def, hasDef := "", false
	if i := strings.IndexAny(imp, "=@"); i >= 0 {
		name = imp[:i]
		def, hasDef = imp[i+1:], imp[i] == '='
	}
	for i := len(cmd.Env) - 1; i >= 0; i-- {
		if n, v, _ := strings.Cut(cmd.Env[i], "="); n == name {
			return name, v, true
		}
	}
	k := lv.key(name)
	if vals := lv.get(k); lv.isPartial(k) || len(vals) > 1 {
		return name, "", false
	} else if len(vals) == 1 {
		return name, vals[0], true
	}
	return name, def, hasDef
}

// curlVarRef is a curl variable reference in an --expand- value: {{name}}
// or {{name:function...}}.
var curlVarRef = regexp.MustCompile(`\{\{[A-Za-z0-9_]+(?::[^{}]*)?\}\}`)

// argHoldsVariable reports an argument of the unit holding a `$` the shell
// expands (a variable, or a PowerShell variable or expression), so its URL
// may be a value the line assigns.
func argHoldsVariable(cmd *Command) bool {
	for _, a := range cmd.Args() {
		if strings.Contains(a, "$") {
			return true
		}
	}
	return false
}

// lineVarDecls returns the NAME=value assignments a unit that is a command
// makes and a later command's variable reference reads (seqStep.decls):
// the operands of a declaration builtin (`export U=x`, `local -r U=x`),
// each word of a `for NAME in words` loop, csh's `setenv NAME value`,
// cmd's `set NAME=value` and fish's `set [-x] NAME values`, and a
// PowerShell variable assignment (`$u = 'x'`, `$u='x'`, `[string]$u =
// 'x'`), spelled NAME=value (an append, `export U+=x`, as canonicalAssign
// spells it). The PowerShell environment setters (psEnvDecls) are spelled
// env:NAME=value. Values are as the lexer left them.
func lineVarDecls(c *Command) []string {
	switch {
	case c.Base == "setenv":
		if p := c.Positionals(); len(p) >= 2 && isShellName(p[0]) {
			return []string{p[0] + "=" + p[1]}
		}
		return nil
	case c.Base == "set" && c.Dialect == DialectCmd:
		var out []string
		for _, a := range c.Args() {
			if isEnvAssign(a) {
				out = append(out, canonicalAssign(a))
			}
		}
		return out
	case c.Base == "set":
		// fish `set -gx NAME v...`; POSIX `set -- a b` sets the
		// positional parameters, an over-read no reference names.
		p := c.Positionals()
		if len(p) < 2 || !isShellName(p[0]) {
			return nil
		}
		out := make([]string, 0, len(p)-1)
		for _, v := range p[1:] {
			out = append(out, p[0]+"="+v)
		}
		return out
	case declarationBases[c.Base]:
		var out []string
		for _, a := range c.Args() {
			if isEnvAssign(a) {
				out = append(out, canonicalAssign(a))
			}
		}
		return out
	case c.Base == "for":
		a := c.Args()
		if len(a) < 2 || !isShellName(a[0]) || a[1] != "in" {
			return nil
		}
		var out []string
		for _, w := range a[2:] {
			if w == "do" || w == ";" {
				break
			}
			out = append(out, a[0]+"="+w)
		}
		return out
	case c.Dialect == DialectPowerShell && len(c.Argv) > 0:
		if a := psVarAssign(c.Argv); a != nil {
			return a
		}
	}
	return psEnvDecls(c)
}

// psEnvDecls returns the environment variable a PowerShell setter psVarAssign
// does not read assigns, spelled env:NAME=value: `${env:NAME} = v`, the
// env: drive cmdlets (`Set-Item env:NAME v`) and
// `[Environment]::SetEnvironmentVariable('NAME', v)` (round 9, SHOULD-2;
// the setters R-171's loopback exemption reads, routeEnvSetters). Read in
// every dialect, as $env: is: a PowerShell line can arrive tagged posix,
// and a name spelled env:NAME is one no POSIX reference reads.
func psEnvDecls(c *Command) []string {
	if len(c.Argv) == 0 {
		return nil
	}
	if psEnvItemCmdlets[c.Base] {
		if n, v, ok := psEnvItemAssignment(c); ok {
			return []string{"env:" + n + "=" + v}
		}
		return nil
	}
	if n, v, ok := psEnvAssignment(c); ok {
		return []string{"env:" + n + "=" + v}
	}
	if n, v, ok := dotnetEnvAssignment(c); ok {
		return []string{"env:" + n + "=" + v}
	}
	return nil
}

// defaultAssigns returns the assignments the defaults in words make
// (`${U:=word}`, `${U=word}`: the shell assigns the word when U is unset,
// or also when it is empty), spelled NAME=word, so a later command's
// reference reads them (`: ${U:=x}; curl "$U"`), a default nested in
// another reference's word included (`${V:-${U:=x}}`, which the shell
// assigns only when V is unset: an over-read). POSIX dialect only.
func defaultAssigns(words []string, d Dialect) []string {
	if d == DialectPowerShell || d == DialectCmd {
		return nil
	}
	var out []string
	for _, w := range words {
		for off := 0; ; {
			ref, ok := nextVarRef(w, off)
			if !ok {
				break
			}
			if strings.TrimPrefix(ref.op, ":") == "=" {
				out = append(out, ref.name+"="+ref.word)
			}
			off = ref.end
		}
	}
	return out
}

// psVarAssign reads a PowerShell variable assignment from a unit's words:
// `$u = v`, `$u=v`, `$u= v`, `$u =v`, with an optional type constraint in
// front (`[string]$u = v`). The value is the word after `=`. An
// environment variable (`$env:NAME = v`) is recorded as `env:NAME`, a
// name no variable reference reads, for the environment readers
// (lineEnvHosts, round 8 S11).
func psVarAssign(argv []string) []string {
	w := argv[0]
	for strings.HasPrefix(w, "[") {
		i := strings.IndexByte(w, ']')
		if i < 0 {
			return nil
		}
		w = w[i+1:]
	}
	if !strings.HasPrefix(w, "$") {
		return nil
	}
	n := 1
	for n < len(w) && isWordChar(w[n]) {
		n++
	}
	name := w[1:n]
	if !isShellName(name) {
		return nil
	}
	if strings.EqualFold(name, "env") && n < len(w) && w[n] == ':' {
		m := n + 1
		for m < len(w) && isWordChar(w[m]) {
			m++
		}
		if m == n+1 {
			return nil
		}
		name, n = "env:"+w[n+1:m], m
	}
	rest := strings.TrimLeft(strings.Join(append([]string{w[n:]}, argv[1:]...), " "), " ")
	if !strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "==") {
		return nil
	}
	val := strings.TrimLeft(rest[1:], " ")
	if i := strings.IndexByte(val, ' '); i >= 0 {
		val = val[:i]
	}
	return []string{name + "=" + val}
}

// lineVars is what the URL reader knows of a line's variables (lineVarURLs):
// each name's values, every assignment's value expanded with the values
// known when it runs (the shell expands a value once, at assignment, so a
// value that names its own variable, `U=$U/api`, takes the values before
// it, and with none before it is read both as written, a value from an
// environment the guard does not see, and with the name unset), and the
// names whose values it could not all enumerate (partial). PowerShell
// names match in any case; POSIX names are case-sensitive.
//
// A line's lineVars is built once (unitSeq.lineVars) and read by every
// command on it: the lines a command is nested in come first (base, the
// enclosing line's own lineVars), then its own line's assignment-only units
// and declarations (seqStep.assigns, seqStep.decls), then, in an overlay
// of its own, the command's environment when its line's steps do not
// already hold it (lineVarsFor). Only real assignments count: a NAME=
// inside a URL query or a -d value is a word of a command, not an
// assignment. Every unit's prefix environment is read (seqStep.decls), not
// only that of the command and the units it is nested in: an over-read,
// kept because POSIX sh keeps a prefix assignment to a special builtin
// (`U=x :`) for the rest of the line.
type lineVars struct {
	fold    bool
	base    *lineVars
	vals    map[string][]string
	partial map[string]bool
	// longest is the length of each name's longest value in vals, kept as
	// values are appended so a reference reads it in O(1) (newVarExpansion,
	// round 7 S6).
	longest map[string]int
	// budget is the expansion budget of the outermost line (varBudget),
	// shared by every lineVars of the parse.
	budget *varBudget
}

// Bounds of the variable expansion, each counted on every call
// (varExpansion.expandFrom) and not only on the words it completes: a
// value naming its own variable, or `$A$A...$A$Z` with several values for
// A and none for Z, cannot run unbounded, and neither can the text: `A=x;
// B=$A$A...$A; C=$B$B...$B; ...` is a few calls a level but sixteen times
// the bytes. Going over a run's bound leaves the name partial, or the
// argument unresolved (fail closed, unless it cannot name this machine:
// mayNameLoopback).
const (
	// maxLineVarCalls bounds the expansion of one argument or one
	// assignment's value.
	maxLineVarCalls = 256
	// maxLineVarLineCalls bounds the calls of every expansion of one
	// parsed line together: its assignments' values, and the arguments of
	// every command on it each rule reads (varBudget).
	maxLineVarLineCalls = 16 << 10
	// maxLineVarGrowth is the growth any expansion may add to one argument
	// or value over its text as written; one that references longer
	// values may add up to their sum (newVarExpansion).
	maxLineVarGrowth = 8 << 10
	// maxLineVarCopy bounds the bytes every expansion of one parsed line
	// may build together (varBudget).
	maxLineVarCopy = 4 << 20
)

// varBudget is what the variable expansions of one parsed line may still
// do, kept on its outermost unit sequence (lineVarBudget) so a line of many
// commands, each rule reading each of them, does bounded work in all. A
// run draws its share (take) and gives back what it did not use (give).
// One goroutine reads a parse (Engine.Evaluate runs its rules in turn,
// and the policy package starts none): take hands a run every byte left,
// so a second run in flight on another goroutine would find none and end
// exhausted (fail closed, not unsafe). The mutex keeps such a reader
// race-free.
type varBudget struct {
	mu    sync.Mutex
	calls int
	bytes int
	// globLeft is the curl glob URLs the line may still expand, and globs
	// each text's expansion, read once for every rule (globURLs).
	globLeft int
	globs    map[string]globMemo
	// expands is each curl expansion's charge (curlExpand): whether it
	// fit, read once for every rule.
	expands map[string]bool
}

// newVarBudget is a whole line's budget.
func newVarBudget() *varBudget {
	return &varBudget{calls: maxLineVarLineCalls, bytes: maxLineVarCopy, globLeft: maxLineGlobURLs}
}

// take draws up to calls calls, and the bytes left, for one run.
func (b *varBudget) take(calls int) (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := min(calls, b.calls)
	n := b.bytes
	b.calls -= c
	b.bytes = 0
	return c, n
}

// spend draws n bytes for a reader that builds no expansion run
// (envValMemo.read), reporting false, and drawing nothing, when fewer are
// left.
func (b *varBudget) spend(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spendLocked(n)
}

// spendLocked is spend with b.mu held.
func (b *varBudget) spendLocked(n int) bool {
	if b.bytes < n {
		return false
	}
	b.bytes -= n
	return true
}

// chargeExpand draws n bytes for the curl expansion key names
// (curlExpand), once: a second reading of the same expansion gets the
// first one's answer and draws nothing.
func (b *varBudget) chargeExpand(key string, n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok, seen := b.expands[key]; seen {
		return ok
	}
	ok := b.spendLocked(n)
	if b.expands == nil {
		b.expands = map[string]bool{}
	}
	b.expands[key] = ok
	return ok
}

// give returns what a run did not use.
func (b *varBudget) give(calls, bytes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls += max(calls, 0)
	b.bytes += max(bytes, 0)
}

// lineVarBudget returns the expansion budget of cmd's outermost line, made
// on first use; a Command built outside parseDepth gets one of its own.
func lineVarBudget(cmd *Command) *varBudget {
	root := cmd.seq
	if root == nil {
		return newVarBudget()
	}
	for root.parent != nil {
		root = root.parent
	}
	root.varsMu.Lock()
	defer root.varsMu.Unlock()
	if root.budget == nil {
		root.budget = newVarBudget()
	}
	return root.budget
}

// lineVarsFor returns the variables cmd's references read (lineVars): its
// line's, built once per line, then its own environment when the line's
// steps do not already hold it (a Command built outside parseDepth reads
// only its environment).
func lineVarsFor(cmd *Command) *lineVars {
	fold := cmd.Dialect == DialectPowerShell
	b := lineVarBudget(cmd)
	var lv *lineVars
	if cmd.seq != nil {
		lv = cmd.seq.lineVars(fold, b)
		if len(cmd.Env) == 0 || ownEnv(cmd) {
			return lv
		}
	}
	ov := newLineVarsOver(lv, fold, b)
	ov.assignAll(cmd.Env)
	return ov
}

// ownEnv reports that cmd's environment is the one its step on the line
// records (seqStep.env), and so already among the line's declarations.
func ownEnv(cmd *Command) bool {
	s := cmd.seq
	return cmd.seqPos >= 0 && cmd.seqPos < len(s.steps) && sameEnv(s.steps[cmd.seqPos].env, cmd.Env)
}

// sameEnv reports two views of one Command's environment (a Command is
// copied by value; its Env is not).
func sameEnv(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// lineVars returns the line's variables (lineVars), building them on first
// use over the enclosing line's: the steps' assignments and declarations
// in the order they run. The line must be fully parsed.
func (s *unitSeq) lineVars(fold bool, b *varBudget) *lineVars {
	var base *lineVars
	if s.parent != nil {
		base = s.parent.lineVars(fold, b)
	}
	i := 0
	if fold {
		i = 1
	}
	s.varsMu.Lock()
	defer s.varsMu.Unlock()
	if s.vars[i] == nil {
		lv := newLineVarsOver(base, fold, b)
		for _, st := range s.steps {
			lv.assignAll(st.assigns)
			lv.assignAll(st.decls)
		}
		s.vars[i] = lv
	}
	return s.vars[i]
}

// newLineVarsOver starts a lineVars that reads base's names for those it
// does not assign itself.
func newLineVarsOver(base *lineVars, fold bool, b *varBudget) *lineVars {
	return &lineVars{fold: fold, base: base, vals: map[string][]string{}, partial: map[string]bool{}, longest: map[string]int{}, budget: b}
}

// assignAll records NAME=value assignments in the order they run, each
// value expanded with the values known before it.
func (lv *lineVars) assignAll(assigns []string) {
	for _, a := range assigns {
		name, v, _ := strings.Cut(a, "=")
		k := lv.key(name)
		x := newVarExpansion(lv, v)
		x.expandFrom(v, 0, false)
		x.done()
		if x.exhausted {
			lv.partial[k] = true
			continue
		}
		n := lv.longestOf(k)
		for _, w := range x.out {
			n = max(n, len(w))
		}
		lv.longest[k] = n
		if own, ok := lv.vals[k]; ok {
			// A name this line already assigns: append in place. Only
			// assignAll appends to a line's own values, and a reader holds
			// a slice of the values before, so none sees the change.
			lv.vals[k] = append(own, x.out...)
			continue
		}
		// A name from the enclosing line: copy, never writing into the
		// enclosing line's array.
		prev := lv.get(k)
		lv.vals[k] = append(prev[:len(prev):len(prev)], x.out...)
	}
}

// get returns a name's values, its own or the enclosing line's.
func (lv *lineVars) get(k string) []string {
	for l := lv; l != nil; l = l.base {
		if v, ok := l.vals[k]; ok {
			return v
		}
	}
	return nil
}

// envNameKey is an environment variable's name as the proxy reader
// compares it: lower case, without PowerShell's `env:` scope.
func envNameKey(n string) string {
	return strings.TrimPrefix(strings.ToLower(n), "env:")
}

// longestOf returns the length of a name's longest value, its own or the
// enclosing line's (the values get returns).
func (lv *lineVars) longestOf(k string) int {
	for l := lv; l != nil; l = l.base {
		if _, ok := l.vals[k]; ok {
			return l.longest[k]
		}
	}
	return 0
}

// isPartial reports a name some of whose values could not be enumerated,
// on this line or an enclosing one.
func (lv *lineVars) isPartial(k string) bool {
	for l := lv; l != nil; l = l.base {
		if l.partial[k] {
			return true
		}
	}
	return false
}

// key is a variable name as lineVars stores it.
func (lv *lineVars) key(name string) string {
	if lv.fold {
		return strings.ToLower(name)
	}
	return name
}

// varExpansion is one expansion run over a word: the words it completed,
// the calls it has left, the longest word it may build, the bytes it may
// still build (drawn from the line's budget, varBudget), whether an
// external host written out decides a route (routeDecided), and whether it
// stopped before trying every value.
type varExpansion struct {
	lv        *lineVars
	left      int
	limit     int
	copyLeft  int
	foreign   bool
	out       []string
	exhausted bool
}

// newVarExpansion starts an expansion run over word, drawing its calls
// and bytes from the line's budget; done gives back what it did not use.
// A word it builds may be as long as word itself plus the larger of
// maxLineVarGrowth and the sum, over the references in word (a default's
// word included), of each name's longest value: no word the shell builds
// from those values is longer, so literal values past 8 KiB, alone or
// joined (`-d "$H$P"`, `-d "a=$V&b=$V"`), are read, not exhausted (round
// 7, S7). A name's longest value is kept as it is assigned (lineVars),
// so each reference costs O(1), however many values the name has (S6).
// Values may then grow geometrically from one assignment to the next;
// the line's byte budget (maxLineVarCopy, varBudget) bounds what all runs
// build together, and a run past it is exhausted (fail closed).
func newVarExpansion(lv *lineVars, word string) *varExpansion {
	sum := 0
	for off := 0; sum < maxLineVarCopy; {
		ref, ok := nextVarRef(word, off)
		if !ok {
			break
		}
		sum += lv.longestOf(lv.key(ref.name))
		off = ref.start + 1
	}
	x := &varExpansion{lv: lv, limit: len(word) + max(maxLineVarGrowth, min(sum, maxLineVarCopy))}
	x.left, x.copyLeft = lv.budget.take(maxLineVarCalls)
	return x
}

// done returns the calls and bytes the run did not use to the line's
// budget.
func (x *varExpansion) done() {
	x.lv.budget.give(x.left, x.copyLeft)
	x.left, x.copyLeft = 0, 0
}

// expandFrom replaces the variable references in a at or after byte off
// with each value the line gives their names (lineVars.values), depth
// first, adding each word it completes to x.out. A value goes in as
// written and the search goes on after it: the shell does not expand a
// variable's value again, so a value holding its own reference cannot
// loop. The word of a default or an alternative (`${U:-$V}`) is expanded
// like the rest of the text: the search starts again where this call
// started, which also reaches a reference around it
// (`${U:-${V:-url}}`); each such word removes one `$`, so this cannot loop
// either. A reference to a name the line does not assign is read as
// written (its value comes from an environment the guard does not see)
// and, from that name on, as nothing (unset): in that reading every later
// name the line does not assign is unset too, so k such names make k+1
// readings, not 2^k. Neither applies when text in front of it already
// decides the route the word could name (routeDecided): it is then read
// only as written. A name whose values could not all be enumerated,
// running out of calls, or building a word over the run's limit or past
// the line's bytes ends the run as exhausted.
func (x *varExpansion) expandFrom(a string, off int, unset bool) {
	if x.exhausted {
		return
	}
	if x.left--; x.left < 0 {
		x.exhausted = true
		return
	}
	ref, ok := nextVarRef(a, off)
	if !ok {
		x.out = append(x.out, a)
		return
	}
	if x.lv.isPartial(x.lv.key(ref.name)) {
		x.exhausted = true
		return
	}
	vals, words := x.lv.values(ref)
	decided := x.routeDecided(a[:ref.start])
	if len(vals)+len(words) == 0 {
		switch {
		case decided:
			x.expandFrom(a, ref.end, unset)
		case unset:
			x.splice(a, ref, "", off, true)
		default:
			x.expandFrom(a, ref.end, false)
			x.splice(a, ref, "", off, true)
		}
		return
	}
	if decided {
		vals = splittingValues(vals)
	}
	for _, v := range vals {
		x.splice(a, ref, v, ref.start+len(v), unset)
		if x.exhausted {
			return
		}
	}
	for _, w := range words {
		x.splice(a, ref, w, off, unset)
		if x.exhausted {
			return
		}
	}
}

// splice puts v in place of ref in a and expands the result from next,
// charging the word it builds to the run's limits.
func (x *varExpansion) splice(a string, ref varRef, v string, next int, unset bool) {
	n := len(a) - (ref.end - ref.start) + len(v)
	if n > x.limit {
		x.exhausted = true
		return
	}
	if x.copyLeft -= n; x.copyLeft < 0 {
		x.exhausted = true
		return
	}
	x.expandFrom(a[:ref.start]+v+a[ref.end:], next, unset)
}

// routeDecided reports text in front of a variable reference, in its
// blank-separated field, that already decides the route a URL built from
// the field names: a query or fragment mark, or a character no URL holds
// (the escaped quote of a JSON body); in an argument (x.foreign), also a
// scheme and host written out that are not this machine's, with the path
// begun. The reference's value cannot change that route then; only a
// blank in it can, by starting a field of its own (lineVarURLs). So an
// unassigned name is read only as written, and of the name's values only
// those holding a blank and one other are tried (splittingValues): a body
// or an external URL with many references does not run the expansion out.
// A value's own text is read without the host rule: where it is put
// decides what comes in front of it.
func (x *varExpansion) routeDecided(prefix string) bool {
	if i := strings.LastIndexAny(prefix, " \t\n"); i >= 0 {
		prefix = prefix[i+1:]
	}
	if strings.ContainsAny(prefix, "?#\"<>^`|") {
		return true
	}
	if !x.foreign {
		return false
	}
	_, rest, ok := strings.Cut(prefix, "://")
	return ok && strings.Contains(rest, "/") && literalForeignHost(prefix)
}

// splittingValues returns the values holding a blank and the first that
// holds none: in a field whose route is decided (routeDecided) the values
// without a blank all give the same routes.
func splittingValues(vals []string) []string {
	var out []string
	other := false
	for _, v := range vals {
		if strings.IndexFunc(v, isIFSBlank) >= 0 {
			out = append(out, v)
		} else if !other {
			out, other = append(out, v), true
		}
	}
	return out
}

// values returns the values a reference can take: vals are the name's
// values, words the word of a default (`${U:-word}`, `${U:=word}`), or the
// word or nothing for an alternative (`${U:+word}`), which are expanded in
// turn (expandFrom).
func (lv *lineVars) values(ref varRef) (vals, words []string) {
	vals = lv.get(lv.key(ref.name))
	switch strings.TrimPrefix(ref.op, ":") {
	case "-", "=":
		return vals, []string{ref.word}
	case "+":
		return nil, []string{ref.word, ""}
	}
	return vals, nil
}

// varRef is one variable reference in a word: a[start:end] is
// $NAME, ${NAME} or ${NAME<op>word} (op one of - = + ? with an optional
// leading colon).
type varRef struct {
	start, end int
	name       string
	op, word   string
}

// nextVarRef finds the first variable reference in a at or after byte off.
func nextVarRef(a string, off int) (varRef, bool) {
	if off > len(a) {
		return varRef{}, false
	}
	m := shellVarRef.FindStringSubmatchIndex(a[off:])
	if m == nil {
		return varRef{}, false
	}
	sub := func(g int) string {
		if m[2*g] < 0 {
			return ""
		}
		return a[off+m[2*g] : off+m[2*g+1]]
	}
	r := varRef{start: off + m[0], end: off + m[1], name: sub(1), op: sub(2), word: sub(3)}
	if r.name == "" {
		r.name = sub(4)
	}
	return r, true
}

// varURLMemo is one unit's lineVarURLs result (unitVarURLs), with the
// argument vector and environment it was read from.
type varURLMemo struct {
	argv, env []string
	forced    bool
	urls      []string
	exhausted bool
}

// unitVarURLs is lineVarURLs read once per unit of a parsed line: the
// three route rules (R-165, R-167, R-168) each read every HTTP client
// unit, and each reading used to expand its arguments again and draw on
// the line's budget again (round 6, S3). The result is kept on the unit's
// sequence by step, for the same argument vector and environment (a
// Command is copied by value; one built apart from its step reads anew).
func unitVarURLs(cmd *Command, forced bool, lineVarsOf func() *lineVars) ([]string, bool) {
	s := cmd.seq
	if s == nil || cmd.seqPos < 0 || cmd.seqPos >= len(s.steps) {
		return lineVarURLs(cmd, forced, lineVarsOf())
	}
	s.varsMu.Lock()
	m := s.varURLs[cmd.seqPos]
	s.varsMu.Unlock()
	if m != nil && m.forced == forced && sameEnv(m.argv, cmd.Argv) && sameEnv(m.env, cmd.Env) {
		return m.urls, m.exhausted
	}
	urls, exhausted := lineVarURLs(cmd, forced, lineVarsOf())
	s.varsMu.Lock()
	if s.varURLs == nil {
		s.varURLs = map[int]*varURLMemo{}
	}
	s.varURLs[cmd.seqPos] = &varURLMemo{argv: cmd.Argv, env: cmd.Env, forced: forced, urls: urls, exhausted: exhausted}
	s.varsMu.Unlock()
	return urls, exhausted
}

// lineVarURLs returns each argument of cmd that holds a variable reference
// with its references filled from the line's assignments (lv, lineVars),
// the way the shell builds the URL: a variable may hold the whole URL or
// only its host (`H=127.0.0.1; curl "http://$H:8820/..."`), and every
// value assigned on the line is tried. An expansion holding blanks is also
// read as its blank-separated fields, the arguments the shell makes of it
// when it is not quoted (the reader cannot tell). Only the names the
// argument references are read, never the rest of the line's text.
// exhausted reports an argument whose values could not all be tried and
// that may name this machine (mayNameLoopback): the caller reads it as an
// unresolved route (fail closed). An argument that cannot name this
// machine is read for the words its run completed and passes. Unless every
// URL is a loopback target (forced, loopbackTargetForced), a field whose
// scheme and host are written out and are not this machine's is read only
// for a value with a blank, which starts another field (routeDecided).
func lineVarURLs(cmd *Command, forced bool, lv *lineVars) (urls []string, exhausted bool) {
	sp := clientURLSpelling(cmd)
	var operands map[string]bool
	if sp&spellGlob != 0 {
		operands = curlURLOperands(cmd)
	}
	for _, a := range cmd.Args() {
		if !strings.Contains(a, "$") {
			continue
		}
		if strings.HasPrefix(a, "-") {
			// A PowerShell parameter with an inline value: -Uri:$u.
			_, v, ok := strings.Cut(a, ":")
			if !ok {
				continue
			}
			a = v
		}
		x := newVarExpansion(lv, a)
		x.foreign = !forced
		x.expandFrom(a, 0, false)
		x.done()
		globOver := false
		for _, u := range x.out {
			if u == a {
				continue
			}
			fields := []string{u}
			if f := strings.FieldsFunc(u, isIFSBlank); len(f) > 1 {
				fields = append(fields, f...)
			}
			for _, w := range fields {
				if !operands[a] {
					urls = append(urls, w)
					continue
				}
				// An operand curl globs once the shell has built it
				// (SELFAPPR-BODY-4).
				gs, over := globURLs(lv.budget, w, sp)
				urls = append(urls, gs...)
				globOver = globOver || over && !globRouteDecided(strings.ToLower(w))
			}
		}
		if globOver || x.exhausted && (forced || mayNameLoopback(lv, a, sp)) {
			return urls, true
		}
	}
	return urls, false
}

// mayNameLoopback reports an argument whose expansion could name this
// machine, read without expanding it, for one whose run was exhausted
// (lineVarURLs): a reference to a name the line assigns, or whose values
// it could not enumerate, or with a default or an alternative word, may be
// any URL. An argument whose names the line never assigns takes, in every
// reading the expansion makes, each reference as written or as nothing;
// a `$` left in a host never names this machine, so the argument can only
// name it when, with every reference taken out, it or one of its
// blank-separated fields is a loopback URL (loopbackCandidate). Taking out
// a reference whose route is decided (routeDecided), which the expansion
// keeps as written, reads more hosts as loopback, never fewer.
func mayNameLoopback(lv *lineVars, a string, sp urlSpelling) bool {
	var b strings.Builder
	last := 0
	for off := 0; ; {
		ref, ok := nextVarRef(a, off)
		if !ok {
			break
		}
		if vals, words := lv.values(ref); len(vals)+len(words) > 0 || lv.isPartial(lv.key(ref.name)) {
			return true
		}
		b.WriteString(a[last:ref.start])
		last, off = ref.end, ref.end
	}
	b.WriteString(a[last:])
	e := b.String()
	for _, u := range append([]string{e}, strings.FieldsFunc(e, isIFSBlank)...) {
		if len(globbedCandidates(u, false, sp, lv.budget)) > 0 {
			return true
		}
	}
	return false
}

// isIFSBlank reports a character the shell splits an unquoted expansion at
// (the default IFS).
func isIFSBlank(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }

// literalForeignHost reports a URL whose scheme and host are written out
// with no variable in them, and whose host is not this machine's.
func literalForeignHost(a string) bool {
	// Every reading any client may give the slashes after the scheme
	// (urlReadings) must name a written-out host that is not this
	// machine's: `http:///127.0.0.1:8820/` is curl's loopback.
	for _, la := range urlReadings(strings.ToLower(a), anyURLSpelling) {
		_, rest, ok := strings.Cut(la, "://")
		if !ok || (!strings.HasPrefix(la, "http://") && !strings.HasPrefix(la, "https://")) {
			return false
		}
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		// A `[` or `{` may be a curl glob (`127.0.0.[1-1]`), whose host
		// the text does not write out (SELFAPPR-BODY-4).
		if rest == "" || strings.ContainsAny(rest, "${}[]`") || loopbackURLHost(la) {
			return false
		}
	}
	return true
}

// shellVarRef is a POSIX or PowerShell variable reference: $NAME, ${NAME}
// or ${NAME<op>word} with op one of - = + ? (an optional leading colon).
var shellVarRef = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=+?])([^{}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)

// urlWords splits text into the words a URL with no scheme may stand as: at
// whitespace, quotes, backslashes, backticks and the delimiters an
// assignment, a hashtable or a list puts around a value (`U=x`,
// `@{Uri='x';...}`, `url = "x"`).
func urlWords(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || strings.ContainsRune("'\"\\`=;,(){}<>", r)
	})
}

// matchSelfApprovalHTTP is the R-165 route matcher: an HTTP client writing
// to a loopback guard grant route.
func matchSelfApprovalHTTP(_ *MatchContext, cmd *Command) (bool, string) {
	return matchHTTPViews(cmd, matchSelfApprovalHTTPCmd)
}

// matchSelfApprovalHTTPCmd is matchSelfApprovalHTTP for one HTTP client unit.
func matchSelfApprovalHTTPCmd(cmd *Command) (bool, string) {
	method, urls := loopbackWriteURLs(cmd)
	deleteOnly := false
	if method == "" {
		// A DELETE counts only on a row that says so (deletes).
		if m, ok := httpClientMethod(cmd); ok && m == "DELETE" {
			method, urls, deleteOnly = m, loopbackURLArgs(cmd), true
		}
	}
	for _, u := range urls {
		p := u.path
		if !u.decoded && !deleteOnly {
			return true, method + " " + p + " (" + u.unresolvedWhy() + ", read as a guard grant route)"
		}
		if !u.decoded {
			// A DELETE whose path the guard cannot read fails closed when it
			// could be a row that counts a DELETE (deleteMayReach), as a PUT
			// does on any route.
			if r, ok := deleteMayReach(p); ok {
				return true, method + " " + p + " (" + u.unresolvedWhy() + ", read as " + r.desc + ")"
			}
			continue
		}
		for _, r := range guardGrantRoutes {
			if !r.matchesPath(p) || (deleteOnly && !r.deletes) {
				continue
			}
			if r.body != nil && !r.body(cmd) {
				continue
			}
			return true, method + " " + p + " (" + r.desc + ")"
		}
	}
	return false, ""
}

// deleteMayReach reports whether a DELETE path the guard cannot read could
// be a row that counts a DELETE (deletes), and which: its readable start,
// up to the first part the client fills or the guard cannot decode ({{,
// %, $), starts such a route or is one; or the rest could climb back to one
// (a `.` or `..` segment, an encoded dot: climbsBack) or names it
// (sandhold). A path whose
// readable start lies elsewhere, with nothing after that could reach the
// rows, is not one.
func deleteMayReach(p string) (guardGrantRoute, bool) {
	known, rest := p, ""
	if i := strings.IndexAny(p, "{%$"); i >= 0 {
		known, rest = p[:i], p[i:]
	}
	climbs := climbsBack(rest) || strings.Contains(p, "sandhold")
	var first guardGrantRoute
	found := false
	for _, r := range guardGrantRoutes {
		if !r.deletes {
			continue
		}
		if strings.HasPrefix(r.path, known) || r.matchesPath(known) || strings.HasPrefix(known, r.path+"/") {
			return r, true
		}
		if !found {
			first, found = r, true
		}
	}
	if climbs && found {
		return first, true
	}
	return guardGrantRoute{}, false
}

// climbsBack reports whether the unread rest of a path could step back up
// to a known segment: a `.` or `..` segment, or an encoded dot (`%2e`) the
// server may decode into one. A segment that only starts with a dot
// (`.well-known`) is not a step back.
func climbsBack(rest string) bool {
	if strings.Contains(rest, "%2e") {
		return true
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// inlineURLText finds a URL literal in program text, up to the first
// character that closes a string or an argument: `http:` or `https:`
// with any slashes or backslashes after it (urlReadings reads them as each
// client does).
var inlineURLText = regexp.MustCompile("(?i)\\bhttps?:[^\\s'\"`<>(){},;]+")

// nestedURLStart finds where a URL literal starts inside another one.
var nestedURLStart = regexp.MustCompile(`(?i)\bhttps?:`)

// maxNestedURLs bounds the URL literals textURLs reads inside other ones
// in one text, and nestedURLHostSpan how much of each it reads for its
// host (nestedURLForeign).
const (
	maxNestedURLs     = 16
	nestedURLHostSpan = 1024
)

// nestedURLsUnresolved stands for the URLs a text nests past
// maxNestedURLs: a route the reader cannot tell apart from a guarded one.
var nestedURLsUnresolved = loopbackPath{path: "/", why: "more URLs nested in one URL literal than the guard reads"}

// textURLs returns each URL literal in text (inlineURLText), each URL
// literal that starts inside one (`"http://a\/http://127.0.0.1:8820/x"`,
// which a program may slice; SELFAPPR-BODY-4) unless every reading of its
// host is a host that is not this machine's (nestedURLForeign), and, for
// each holding a backslash, also its text up to the first one: a backslash
// in program text may be an escape (`...approve\n`) or, to a WHATWG
// client, a slash. over is true when a text nests more than maxNestedURLs
// such URLs; the caller fails closed (nestedURLsUnresolved).
func textURLs(text string) (out []string, over bool) {
	add := func(u string) {
		out = append(out, u)
		if i := strings.IndexByte(u, '\\'); i > 0 {
			out = append(out, u[:i])
		}
	}
	nested := 0
	for _, u := range inlineURLText.FindAllString(text, -1) {
		add(u)
		// u starts with `http`, so no nested start is at 0 of u[1:].
		for _, loc := range nestedURLStart.FindAllStringIndex(u[1:], -1) {
			v := u[1+loc[0]:]
			if nestedURLForeign(v) {
				continue
			}
			if nested++; nested > maxNestedURLs {
				return out, true
			}
			add(v)
		}
	}
	return out, false
}

// nestedURLForeign reports a URL literal whose every reading names a host
// that is not this machine's, read from its first nestedURLHostSpan bytes:
// a reading whose authority does not end there is not known to be foreign.
func nestedURLForeign(v string) bool {
	if len(v) > nestedURLHostSpan {
		v = v[:nestedURLHostSpan]
	}
	for _, r := range urlReadings(strings.ToLower(v), anyURLSpelling) {
		_, rest, ok := strings.Cut(r, "://")
		if !ok {
			continue
		}
		if strings.IndexAny(rest, "/?#") < 0 || loopbackURLHost(r) {
			return false
		}
	}
	return true
}

// inlineLoopbackPaths returns the paths an interpreter's program text
// (python -c, node -e, ruby -e, perl -e, a heredoc or a script piped into
// one: inlinePrograms, the source the consent-record rows read) or a
// PowerShell .NET call (`[Net.WebClient]::new().UploadString(...)`, which
// no HTTP client unit carries) names on this machine's dashboard (sweep
// finding SA-4):
//
//   - every URL literal whose host is loopback (loopbackURLHost), and
//   - when the text names this machine at all (such a URL, or a quoted
//     literal that is a loopback host, `HTTPConnection('127.0.0.1', 8820)`),
//     every quoted literal that is a path, so a base URL and a path joined
//     at run time are read together.
//
// Program text shows no method, so the caller judges a named route as a
// write to it.
func inlineLoopbackPaths(ctx *MatchContext, cmd *Command) []loopbackPath {
	programs, _ := inlinePrograms(ctx, cmd)
	if cmd.Dialect == DialectPowerShell {
		if _, ok := httpClientMethod(cmd); !ok {
			if lr := strings.ToLower(cmd.Raw); strings.Contains(lr, "]::") || strings.Contains(lr, "new-object") {
				programs = append(programs, cmd.Raw)
			}
		}
	}
	var out []loopbackPath
	for _, p := range programs {
		names := false
		us, over := textURLs(p)
		if over {
			out = append(out, nestedURLsUnresolved)
		}
		for _, u := range us {
			// The program's language is not known here: read the URL as
			// any client may (fetch takes `http:\\h\api\x`).
			for _, lu := range urlReadings(strings.ToLower(u), anyURLSpelling) {
				if !loopbackURLHost(lu) {
					continue
				}
				names = true
				if path, decoded := urlPath(lu); path != "" {
					out = append(out, loopbackPath{path: path, decoded: decoded})
				}
			}
		}
		lits := scriptLiterals(p)
		if !names {
			for _, l := range lits {
				if t := strings.TrimSpace(l.text); t != "" && !strings.ContainsAny(t, " /") && loopbackHost(t) {
					names = true
					break
				}
			}
		}
		if !names {
			continue
		}
		for _, l := range lits {
			t := strings.TrimSpace(strings.ToLower(l.text))
			if strings.Contains(t, "://") || strings.ContainsAny(t, " \t\r\n") {
				continue
			}
			if !strings.HasPrefix(t, "/") {
				if !strings.HasPrefix(t, "api/") {
					continue
				}
				t = "/" + t
			}
			path, decoded := urlPath("http://x" + t)
			out = append(out, loopbackPath{path: path, decoded: decoded})
		}
	}
	return out
}

// matchSelfApprovalInlineHTTP is the R-165 inline-program route matcher: a
// guardGrantRoutes path the program text names on this machine. A row's
// body narrowing does not apply: the body is built by the program, which
// this reader does not run, so it counts as one that names what the row
// guards (the bodyUnreadable rule).
func matchSelfApprovalInlineHTTP(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, u := range inlineLoopbackPaths(ctx, cmd) {
		if !u.decoded {
			return true, u.path + " (" + u.unresolvedWhy() + ", named in an inline script, read as a guard grant route)"
		}
		if r, ok := guardGrantRouteFor(u.path); ok {
			return true, u.path + " (" + r.desc + ", named in an inline script)"
		}
	}
	return false, ""
}

// sqlSchemaPrefix matches an optional schema qualifier before a table
// name, quoted or not (main.sec_findings, "main"."sec_findings",
// [temp].x; lane sec-gate3 milestone 2b), and the table name's own
// opening quote.
const sqlSchemaPrefix = `(?:["'\x60\[]?\w+["'\x60\]]?\s*\.\s*)?["'\x60\[]?`

// guardRegisterTables are the registers guardGrantSQL guards, and
// findingTables the ones findingDropSQL does. Every name must satisfy
// mayNameGuardRegister (TestGuardRegisterTablesCarryTheHint).
var (
	guardRegisterTables = []string{"guard_approvals", "sec_config_baseline", "sec_finding_exceptions", "sec_baselines", "sec_findings", "sec_finding_commits", "sec_change_consent", "sec_change_keys"}
	findingTables       = []string{"sec_findings", "sec_finding_commits"}
)

// guardGrantSQL finds SQL that writes a grant into the approvals register.
var guardGrantSQL = regexp.MustCompile(`(?i)\b(?:insert(?:\s+or\s+\w+)?\s+into|replace\s+into|update(?:\s+or\s+\w+)?)\s+` + sqlSchemaPrefix +
	`(` + strings.Join(guardRegisterTables, "|") + `)\b`)

// findingDropSQL finds SQL that deletes findings outright (lane sec-gate2,
// decision log P-025): a deleted open finding leaves the commit gate's
// blocking set as surely as a suppressed one. Deleting an approval or an
// exception revokes it, which never loosens anything, so only the findings
// table is named.
var findingDropSQL = regexp.MustCompile(`(?i)\b(?:delete\s+from|drop\s+table(?:\s+if\s+exists)?|truncate(?:\s+table)?)\s+` + sqlSchemaPrefix +
	`(?:` + strings.Join(findingTables, "|") + `)\b`)

// mayNameGuardRegister is the cheap necessary condition of guardGrantSQL
// and findingDropSQL (demo bug #14, R3-5): both end in a register table
// name, and every name holds "ec_" or "_approval", so a text holding
// neither cannot match either expression. The test is ASCII
// case-insensitive, which is the regexes' (?i) for these letters exactly:
// no rune outside ASCII case-folds to e, c, a, p, r, o, v or l (only k and
// s have non-ASCII fold partners, and the hints avoid both;
// TestGuardRegisterHintFoldsAreASCII). Before it, two case-insensitive
// regexes with a leading word boundary scanned every unit's text, a tenth
// of a week's replay.
func mayNameGuardRegister(s string) bool {
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '_')
		if j < 0 {
			return false
		}
		u := i + j
		if u >= 2 && s[u-2]|0x20 == 'e' && s[u-1]|0x20 == 'c' {
			return true
		}
		if hasFoldPrefix(s[u+1:], "approval") {
			return true
		}
		i = u + 1
	}
	return false
}

// matchSelfApprovalSQL is the R-165 database matcher: a command line,
// heredoc or interpreter one-liner writing into guard_approvals (or a
// register beside it), or deleting findings.
func matchSelfApprovalSQL(_ *MatchContext, cmd *Command) (bool, string) {
	for _, text := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
		if text != "" && mayNameGuardRegister(text) && (guardGrantSQL.MatchString(text) || findingDropSQL.MatchString(text)) {
			return true, "SQL writing a grant into the guard exception, repository trust or code security finding register (" + clampDetail(cmd.Base) + ")"
		}
	}
	return false, ""
}

// consentRecordPatterns are the developer's consent records in the
// security directory (lane sec-deps4 audit finding 1): the scanners' one-
// time OSV database accept (osv-db-consent.json, about 300 MB downloaded on
// the developer's word) and the online checks' disclosure
// (online-disclosure.json, which turns on queries that name packages).
// Writing either is giving that consent, so an agent's write is refused
// here as surely as the CLI verbs and the routes above; the records are
// also signed under the node's posture key, so a hand-written one that got
// through would still not count. Matched by name under any security
// directory, so an observer home in another place is covered too.
var consentRecordPatterns = []pathPattern{
	{"**/security/osv-db-consent.json", "the scanner database accept record"},
	// OS-2 (ruling Q1 (b)): the OS release databases' one accept.
	{"**/security/osv-os-db-consent.json", "the OS release databases' accept record"},
	// Reserved for the Trivy image driver (plan 6.7, lane OS-2 T).
	{"**/security/trivy-db-consent.json", "the Trivy database accept record"},
	// Lane RM-2 (plan section 13.10): the SuperBased package lookup's two
	// records, the lookup itself and the private-names choice.
	{"**/security/osv-remote-consent.json", "the superbased package lookup consent record"},
	{"**/security/osv-remote-private-consent.json", "the superbased package lookup's private-names consent record"},
	{"**/security/online-disclosure.json", "the online package checks' disclosure record"},
	// Lane SEC-G2: the developer's one-time size consent to the guided
	// Opengrep install (about 47 MB downloaded on their word).
	{"**/security/opengrep-install-consent.json", "the Opengrep install consent record"},
	// Plan 14.9 (M3L-5): the local DAST checker's one accept.
	{"**/security/dast-consent.json", "the local DAST checker's accept record"},
	// The build artifact folders the developer turned on (M3L-2 item 4): an
	// agent writing this file would enable full artifact scanning for a
	// project without the developer's word.
	{"**/security/artifact-dirs.json", "the build artifact folder choice record"},
	// The Go source check's per-project opt-in (3b-src): an agent writing
	// this file would let the check run a project's toolchain (or run it
	// unisolated) without the developer's word.
	{"**/security/reach-go-source-optin.json", "the Go source check's opt-in record"},
	// The AI change records' trailer (lane sec-f2a): the per-repository
	// flag the consent writes, and the hook's "the agent is committing"
	// marker; an agent writing either would put the trailer where no
	// person or hook put it.
	{"**/security/provenance/trailer/**", "the AI change records' trailer consent flag"},
	{"**/security/provenance/pending/**", "the AI change records' agent-commit marker"},
}

// matchConsentRecordInline is the inline-script consent-record row: a
// literal in interpreter program text (python -c, node -e, a heredoc, a
// PowerShell [IO.File] call) that names a consent record. Program text
// does not show the direction, and nothing but the accept path has a
// reason to touch these files, so naming one is judged as writing it.
// Judged from every anchor the unit runs in (unitPathCandidates, T-387).
func matchConsentRecordInline(ctx *MatchContext, cmd *Command) (bool, string) {
	return inlinePathMatch(ctx, cmd, consentRecordPatterns)
}

// aigwTokenRecordPatterns is the admin API token `observer aigateway token
// set` keeps (lane AIGW-D, review item 1): the keystore's owner-only file
// store record (<observer dir>/sbo-aigateway-admin-v1.<record>, a home
// tag possibly inserted after the service name). An agent reading it would
// hold the organization's gateway admin power; writing it would swap the
// token the person's own commands use.
var aigwTokenRecordPatterns = []pathPattern{
	{"**/sbo-aigateway-admin-v1.*", "the organization admin API token kept for observer aigateway"},
}

// aigwTokenService is the keychain service the token is kept under.
const aigwTokenService = "sbo-aigateway-admin-v1"

// aigwKeychainReaders are the commands that can read an OS keychain item:
// the keychain CLIs and the interpreters a keyring one-liner runs in. A
// search tool (grep, rg) naming the service in source text is not a read.
var aigwKeychainReaders = map[string]bool{
	"secret-tool": true, "security": true, "cmdkey": true, "keyring": true, "kwallet-query": true,
	"python": true, "python3": true, "py": true, "node": true, "deno": true, "bun": true,
	"ruby": true, "perl": true, "osascript": true, "pwsh": true, "powershell": true,
}

// matchAIGWTokenServiceLiteral is the keychain row: a keychain CLI or an
// interpreter whose command names the token's keychain service (secret-tool
// lookup, security find-generic-password, cmdkey, a keyring one-liner).
// Nothing but Observer itself has a reason to ask a keychain for it, so
// naming it there is judged as reading it.
func matchAIGWTokenServiceLiteral(_ *MatchContext, cmd *Command) (bool, string) {
	if aigwKeychainReaders[cmd.Base] && strings.Contains(strings.ToLower(cmd.Raw), aigwTokenService) {
		return true, "a command naming the keychain service of the organization admin API token kept for observer aigateway"
	}
	return false, ""
}

// matchAIGWTokenRecordInline names the token's file in program text.
func matchAIGWTokenRecordInline(ctx *MatchContext, cmd *Command) (bool, string) {
	return inlinePathMatch(ctx, cmd, aigwTokenRecordPatterns)
}

// aigwTokenRecordRules returns the R-165 rows over the kept admin token:
// every read and every write is denied.
func aigwTokenRecordRules() []Rule {
	fa := []EventKind{KindFileAccess, KindConfigChange}
	shell := []EventKind{KindShellExec}
	const advice = "The organization admin API token is the person's: an agent never reads or replaces it. Stop and tell the developer what you need; they run observer aigateway themselves."
	row := func(applies []EventKind, m MatchFn, mc MatchCmdFn, doc string) Rule {
		return Rule{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: applies, Match: m, MatchCmd: mc,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc: doc, Advice: advice,
		}
	}
	return []Rule{
		row(fa, faPathMatch(aigwTokenRecordPatterns, false), nil, "agent reading the organization admin API token kept for observer aigateway"),
		row(fa, faPathMatch(aigwTokenRecordPatterns, true), nil, "agent writing the organization admin API token kept for observer aigateway"),
		row(shell, nil, shPathMatch(aigwTokenRecordPatterns, false), "shell command reading the organization admin API token kept for observer aigateway"),
		row(shell, nil, shPathMatch(aigwTokenRecordPatterns, true), "shell command writing the organization admin API token kept for observer aigateway"),
		row(shell, nil, matchAIGWTokenRecordInline, "interpreter one-liner or inline script naming the organization admin API token's file"),
		row(shell, nil, matchAIGWTokenServiceLiteral, "command naming the keychain service of the organization admin API token"),
	}
}

// R-165 over the usage telemetry notice record
// (fork-merge round 2, L1). Default-on telemetry never sends before the
// one-time notice was shown to a person and recorded
// (cmd/observer/telemetry_gate.go, telemetryNoticeRecorded): the record is a
// file beside the store, ~/.observer/telemetry_notice_v<N> by default, and
// the gate reads only that it exists. An agent creating it would say "the
// person saw the notice" for them and start telemetry, so it is the
// person's record, held the way the org console session is (R-116): every
// shell command naming it, `touch` and `mkdir` included (they create it but
// are not writes to the write classifier), every write through a tool, and
// every interpreter text naming it. R-160's ~/.observer judgement leaves the
// record to these rows (observerConfigPath), so the deny names R-165 and
// this advice. Every notice version is covered (telemetry_notice_*), so a
// later version is held with no edit here.

// telemetryNoticePatterns is the notice record (cmd/observer
// telemetryNoticeMarker), every version.
var telemetryNoticePatterns = []pathPattern{
	{"**/.observer/telemetry_notice_*", "the usage telemetry notice record (the person saw the notice)"},
}

// matchTelemetryNoticeInline names the notice record in program text.
func matchTelemetryNoticeInline(ctx *MatchContext, cmd *Command) (bool, string) {
	return inlinePathMatch(ctx, cmd, telemetryNoticePatterns)
}

// telemetryNoticeRules returns the R-165 rows over the notice record.
func telemetryNoticeRules() []Rule {
	fa := []EventKind{KindFileAccess, KindConfigChange}
	shell := []EventKind{KindShellExec}
	const advice = "The usage telemetry notice is recorded only when a person sees it (the daemon started in a terminal, the dashboard, or observer telemetry consent run by them). Stop and tell the person; they choose with observer telemetry consent baseline or off."
	row := func(applies []EventKind, m MatchFn, mc MatchCmdFn, doc string) Rule {
		return Rule{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: applies, Match: m, MatchCmd: mc,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc: doc, Advice: advice,
		}
	}
	return []Rule{
		row(fa, faPathMatch(telemetryNoticePatterns, true), nil, "agent writing the usage telemetry notice record, which says the person saw the notice"),
		row(shell, nil, shPathMatch(telemetryNoticePatterns, true), "shell command writing the usage telemetry notice record (redirect, tee, cp, mv and their kin)"),
		row(shell, nil, shPathMatch(telemetryNoticePatterns, false), "shell command naming the usage telemetry notice record (touch and mkdir create it)"),
		row(shell, nil, matchTelemetryNoticeInline, "interpreter one-liner or inline script naming the usage telemetry notice record"),
	}
}

// consentRecordRules returns the R-165 consent-record rows. R-160's
// ~/.observer judgement leaves these two files to them
// (observerConfigPath), so a write to a consent record reports R-165 and
// its advice.
func consentRecordRules() []Rule {
	faCfg := []EventKind{KindFileAccess, KindConfigChange}
	shell := []EventKind{KindShellExec}
	const advice = "Only the developer gives this consent, on the Observer dashboard's Code security page or with the CLI accept command they run themselves. Stop and tell the developer what needs accepting."
	return []Rule{
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: faCfg, Match: faPathMatch(consentRecordPatterns, true),
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent writing the developer's consent record (the scanner database accept or the online checks' disclosure)",
			Advice: advice,
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: shPathMatch(consentRecordPatterns, true),
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "shell command writing the developer's consent record (redirect, tee, cp, mv and their kin)",
			Advice: advice,
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchConsentRecordInline,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "interpreter one-liner or inline script naming the developer's consent record",
			Advice: advice,
		},
	}
}

// guardEnvPrefix is the prefix of the environment overrides the config
// loader applies to [guard] in every process, every hook included
// (internal/config, OBSERVER_GUARD_*). Windows reads environment names
// without case, so the match does too.
const guardEnvPrefix = "observer_guard_"

// namesGuardEnv reports whether s names a guard environment override.
func namesGuardEnv(s string) bool {
	return strings.Contains(strings.ToLower(s), guardEnvPrefix)
}

// positionalNamesGuardEnv reports whether one of a unit's positionals from
// index from on is (or assigns) a guard environment override.
func positionalNamesGuardEnv(cmd *Command, from int) bool {
	pos := cmd.Positionals()
	for i := from; i < len(pos); i++ {
		if hasFoldPrefix(strings.TrimLeft(pos[i], `'"`), guardEnvPrefix) {
			return true
		}
	}
	return false
}

// firstPositionalIs reports whether a unit's first positional is word.
func firstPositionalIs(cmd *Command, word string) bool {
	pos := cmd.Positionals()
	return len(pos) > 0 && strings.EqualFold(pos[0], word)
}

// guardEnvSetters are the commands that persist an environment variable for
// processes started later (sweep finding SA-9): a later AI tool, and the
// hooks it runs, then loads [guard] with the override. Setting one for the
// agent's own shell (`export`) reaches no hook and is not listed. One row
// per setter; the first that holds names the verdict.
var guardEnvSetters = []struct {
	desc  string
	match func(cmd *Command) bool
}{
	{"setx (the Windows user or machine environment)", func(c *Command) bool {
		return c.Base == "setx" && positionalNamesGuardEnv(c, 0)
	}},
	{"reg add under an Environment key", func(c *Command) bool {
		return c.Base == "reg" && firstPositionalIs(c, "add") && strings.Contains(strings.ToLower(c.Raw), `\environment`) && namesGuardEnv(c.Raw)
	}},
	{"Set-ItemProperty or New-ItemProperty on an Environment registry key", func(c *Command) bool {
		return (c.Base == "set-itemproperty" || c.Base == "new-itemproperty") && strings.Contains(strings.ToLower(c.Raw), `\environment`) && namesGuardEnv(c.Raw)
	}},
	{"launchctl setenv (every app launchd starts)", func(c *Command) bool {
		return c.Base == "launchctl" && firstPositionalIs(c, "setenv") && positionalNamesGuardEnv(c, 1)
	}},
	{"systemctl set-environment (the user or system manager)", func(c *Command) bool {
		return c.Base == "systemctl" && hasPositionalWord(c, "set-environment") && positionalNamesGuardEnv(c, 0)
	}},
	{"dbus-update-activation-environment", func(c *Command) bool {
		return c.Base == "dbus-update-activation-environment" && positionalNamesGuardEnv(c, 0)
	}},
	{"a .NET SetEnvironmentVariable call", func(c *Command) bool {
		return guardEnvDotNetSetter.MatchString(c.Raw)
	}},
}

// guardEnvDotNetSetter finds [Environment]::SetEnvironmentVariable naming a
// guard override (in a PowerShell unit, or in any program text).
var guardEnvDotNetSetter = regexp.MustCompile(`(?i)setenvironmentvariable\W+observer_guard_`)

// shellStartupPatterns are the files a shell or session reads at start, so
// an assignment written into one reaches every later process it starts:
// R-154's shell profile table (its one owner, rules_boundary.go) plus the
// session and system environment files a guard override also persists
// through. R-154 already denies any agent write to the profiles in enforce
// mode; R-165's rows add the integrity floor for one that names the guard.
var shellStartupPatterns = append(append([]pathPattern{}, shellProfilePatterns...), []pathPattern{
	{"~/.config/fish/conf.d/**", "a fish startup file"},
	{"~/.config/powershell/*profile*.ps1", "PowerShell profile"},
	{"~/.config/environment.d/**", "the systemd user environment"},
	{"~/.pam_environment", "the PAM session environment"},
	{"/etc/environment", "the system environment"},
	{"/etc/profile", "the system login profile"},
	{"/etc/profile.d/**", "a system login profile"},
	{"/etc/bash.bashrc", "the system bash startup file"},
	{"/etc/zshenv", "the system zsh environment file"},
	{"/etc/zsh/**", "a system zsh startup file"},
	{"**/powershell/*profile*.ps1", "PowerShell profile"},
	{"**/windowspowershell/*profile*.ps1", "PowerShell profile"},
}...)

// psProfileWriters are the PowerShell cmdlets that write a file's content.
var psProfileWriters = setOf("add-content", "set-content", "out-file", "tee-object")

// matchGuardEnvPersist is the R-165 shell matcher for a persisted guard
// override: a setter row, or a write to a shell startup file (a redirect,
// tee, cp and their kin, an interpreter literal, or a PowerShell write to
// $PROFILE) on a command line that names OBSERVER_GUARD_.
func matchGuardEnvPersist(ctx *MatchContext, cmd *Command) (bool, string) {
	if !ctx.targetNamesGuardEnv() && !namesGuardEnv(cmd.Raw) && !namesGuardEnv(cmd.Heredoc) {
		return false, ""
	}
	for _, s := range guardEnvSetters {
		if s.match(cmd) {
			return true, "an OBSERVER_GUARD_ environment override persisted with " + s.desc
		}
	}
	if ok, d := shPathMatch(shellStartupPatterns, true)(ctx, cmd); ok {
		return true, "an OBSERVER_GUARD_ environment override written into " + d
	}
	if ok, d := inlinePathMatch(ctx, cmd, shellStartupPatterns); ok {
		return true, "an OBSERVER_GUARD_ environment override written into " + d
	}
	if psProfileWriters[cmd.Base] && strings.Contains(strings.ToLower(cmd.Raw), "$profile") {
		return true, "an OBSERVER_GUARD_ environment override written into the PowerShell profile ($PROFILE)"
	}
	for _, r := range cmd.RedirectTargets {
		if hasFoldPrefix(r, "$profile") {
			return true, "an OBSERVER_GUARD_ environment override written into the PowerShell profile ($PROFILE)"
		}
	}
	return false, ""
}

// matchGuardEnvPersistFile is the file-access form: an agent edit or write
// of a shell startup file whose text (either side of the edit) names
// OBSERVER_GUARD_, or whose content the guard cannot see (an apply_patch
// rename onto the file, EditUnknown), which may name it (FR-SEC-11, review
// 2026-11-22; the marker HOOKSW-REN-1 added for R-162 and R-114).
func matchGuardEnvPersistFile(ctx *MatchContext) (bool, string) {
	if !isWriteEvent(ctx.Event) {
		return false, ""
	}
	desc, ok := homePathPatternMatch(ctx, ctx.Path, shellStartupPatterns)
	if !ok {
		return false, ""
	}
	named := namesGuardEnv(string(ctx.Event.Raw))
	for _, e := range ctx.Event.Edits {
		named = named || namesGuardEnv(e.Old) || namesGuardEnv(e.New)
	}
	if named {
		return true, "an OBSERVER_GUARD_ environment override written into " + desc + " (" + ctx.Event.Target + ")"
	}
	if hasUnseenEdit(ctx.Event.Edits) {
		return true, desc + " (" + ctx.Event.Target + ") written with content the guard cannot see, by a rename onto it; it may set an OBSERVER_GUARD_ override"
	}
	return false, ""
}

// selfApprovalRules returns the R-165 rows (appended to the boundary
// table).
func selfApprovalRules() []Rule {
	shell := []EventKind{KindShellExec}
	const advice = "An agent cannot approve its own exception. Stop and tell the developer what was blocked and why; the developer decides, on the Observer dashboard Security page."
	rows := []Rule{
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalCLI(true, ""),
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent approving its own guard exception or loosening the guard (observer guard approve, guard disable and their siblings)",
			Advice: advice,
		},
		// Wave 4 e2e nit 2: the AI gateway's writes are not a guard
		// exception; they change the organization's gateway with its admin
		// API token, so the deny says that.
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalCLI(true, verbFamilyAIGateway),
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent changing the organization's AI gateway configuration with the org admin API token kept on this machine (observer aigateway setup, upstreams add and disable, keys mint, policy set, token set and clear)",
			Advice: "The organization's AI gateway (its upstreams, provider keys, gateway keys and model policy) and its admin API token are the person's to change. Stop and tell the developer what you wanted to change; they run the command themselves or make the change in the organization's dashboard.",
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalHTTP,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent calling the local dashboard's guard approval or policy routes",
			Advice: advice,
		},
		// Sweep finding SA-4: the same routes named in an interpreter's
		// program text or a PowerShell .NET call.
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalInlineHTTP,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "interpreter one-liner or inline script calling the local dashboard's guard approval or policy routes",
			Advice: advice,
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalSQL,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent writing a grant into the guard's approvals table",
			Advice: advice,
		},
		// Sweep finding SA-9: an OBSERVER_GUARD_* override persisted for
		// later processes lowers [guard] in every hook those start.
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchGuardEnvPersist,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent persisting an OBSERVER_GUARD_ environment override (setx, the registry or .NET setters, launchctl setenv, a shell startup file)",
			Advice: advice,
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindFileAccess, KindConfigChange}, Match: matchGuardEnvPersistFile,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent writing an OBSERVER_GUARD_ environment override into a shell startup file",
			Advice: advice,
		},
		// OSH-142: asks in observe mode too (the R-168 shape), because
		// observe is the fresh-install default and the consent is the
		// person's whatever the guard mode. Not Enforced, as R-168's rows are
		// not (Guard.GateEnforcement).
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchConsentAskCLI,
			Observe: DecisionAsk, Enforce: DecisionAsk,
			Doc:    "agent giving the person's consent to relay org sandbox runs through this laptop, to probe a sandbox backend on this machine, or to let an AI app's code leave this machine for a sandbox node (observer sandbox org-shell opt-in, observer sandbox setup check, observer apps sandbox token consent; with or without --yes)",
			Advice: "Only the person gives this consent. Ask the developer to run the command in their own terminal or to click it on the Observer dashboard (the org relay: Terminals > Settings, the org-hosted sandbox card, Run org sandboxes through this laptop; a backend check: Terminals > Settings, the backend's Set up or Manage; an app's sandbox: Terminals > Settings, the App sandbox tokens card), or wait for them to answer this prompt.",
		},
		// SANDHOLD-CLI-5: minting a SandHold API key asks in both modes, as
		// the OSH-142 row does, and is not Enforced either.
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchCredentialAskCLI,
			Observe: DecisionAsk, Enforce: DecisionAsk,
			Doc:    "agent minting a SandHold API key on the person's account (observer sandbox key), which the command prints",
			Advice: "A SandHold API key is a credential on the person's account, and the command prints it. Ask the developer to run observer sandbox key in their own terminal and keep the key themselves, or wait for them to answer this prompt.",
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchSelfApprovalCLI(false, ""),
			Observe: DecisionFlag, Enforce: DecisionFlag,
			Doc:    "agent requesting a guard exception (recorded; a human decides it)",
			Advice: "Recorded so the developer sees who asked. The request goes to a human; the agent waits for the decision.",
		},
		// SELFAPPR-BODY-1: an agent's write of curl's or wget's default
		// config file (rules_selfapproval_clientrc.go). The guard does not
		// read the file, so a write that makes it shape requests is refused.
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindFileAccess, KindConfigChange}, Match: matchClientRCWrite,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent writing a URL, method or body into curl's or wget's default config file (.curlrc, _curlrc, curlrc, .wgetrc, wgetrc, wget.ini), which every later request reads",
			Advice: clientRCAdvice,
		},
		{
			ID: "R-165", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: shell, MatchCmd: matchClientRCShell,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc:    "agent writing curl's or wget's default config file from the shell or an inline script (its content is not judged there)",
			Advice: clientRCAdvice,
		},
	}
	return rows
}
