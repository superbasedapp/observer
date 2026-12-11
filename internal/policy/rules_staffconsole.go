package policy

import "strings"

// rules_staffconsole.go: R-115 over the staff console's CLI (L3, 2026-12-06;
// its own id since U149b, 2026-12-09: the rows were R-165's, and one id's
// rows live in one file, tests/invariant TestGuardRuleIDsAreAllocatedOnce).
// R-115 is an integrity rule like R-165 (IsIntegrityRuleID, the integrity
// followers and the loose level's holds), so the move changes no verdict.
// `observer-cloud staff login` stores a staff session of the staff member who
// approved it with a passkey (internal/cloudserver/api/staffdevice.go), and
// the staff write verbs change the platform with it (availability inputs,
// the signed availability envelope's issue, an org's components). The staff
// console checks the member's role and the passkey's freshness but cannot
// tell a person from an agent in that person's shell, so the guard denies an
// agent every staff write verb, the login itself (the session it stores is a
// credential the person approved for themselves), and every read or write of
// the stored session file. The staff read verbs and `staff logout` stay open.
//
// The observer-cloud binary is a separate program, so its verbs cannot be
// registered at runtime the way `observer`'s remote consoles are
// (RegisterRemoteVerbs): this table is static, and cmd/observer-cloud's
// TestEveryStaffWriteVerbIsGuarded fails when a staff write route's verb has
// no row here.

// observerCloudStaffGuarded are the `observer-cloud` subcommand paths R-115
// denies an agent, each with the verb's own flags (cmd/observer-cloud; the
// binary has no root flags), so its help is read the way pflag parses the
// line (helpThrough, A5): `--reason --help` gives the reason "--help" and
// runs the verb. cmd/observer-cloud's TestStaffVerbRowsHelpMatchesCobra
// fails when a row's reading drifts from the verb's.
var observerCloudStaffGuarded = []struct {
	path  []string
	desc  string
	flags cliFlags
}{
	{
		[]string{"staff", "login"},
		"signs this machine in to the staff console as the staff member who approves it with a passkey",
		cliFlags{value: setOf("--client", "--session-file", "--url")},
	},
	{
		[]string{"staff", "availability", "set"},
		"changes an availability input of the platform with a staff session",
		cliFlags{value: setOf("--reason", "--session-file", "--value")},
	},
	{
		[]string{"staff", "availability", "delete"},
		"removes an availability input of the platform with a staff session",
		cliFlags{value: setOf("--reason", "--session-file"), boolean: setOf("--yes")},
	},
	{
		[]string{"staff", "availability", "issue"},
		"asks the control plane to sign and deliver the availability envelope with a staff session",
		cliFlags{value: setOf("--base-version", "--inputs-digest", "--reason", "--session-file"), boolean: setOf("--yes")},
	},
	{
		[]string{"staff", "availability", "cancel"},
		"cancels an availability issue request with a staff session",
		cliFlags{value: setOf("--reason", "--session-file"), boolean: setOf("--yes")},
	},
	{
		[]string{"staff", "orgs", "component", "set"},
		"turns an org's component on or off with a staff session",
		cliFlags{value: setOf("--reason", "--session-file"), boolean: setOf("--off", "--on", "--yes")},
	},
	// The operator's team create allow-list writes (teamallowlist.go: the
	// staff store login on the cloud box, the same list the console's Team
	// allow-list screen changes).
	{
		[]string{"staff", "team-allowlist", "add"},
		"adds an account or email domain to the platform's team create allow-list",
		cliFlags{value: setOf("--account", "--domain", "--reason")},
	},
	{
		[]string{"staff", "team-allowlist", "remove"},
		"removes an entry from the platform's team create allow-list",
		cliFlags{value: setOf("--entry", "--reason")},
	},
	// The operator's resume of a blocked deletion (orgdeletion.go: the staff
	// store login on the cloud box, the same resume the console's Deletions
	// screen sends): the driver then purges or restores the org.
	{
		[]string{"deletions", "resume"},
		"clears a blocked org or account deletion so the deletion driver carries it on",
		cliFlags{value: setOf("--reason"), boolean: setOf("--skip-deactivation-wait", "--yes")},
	},
}

// ObserverCloudStaffGuardedVerbs returns the guarded `observer-cloud` paths
// (for cmd/observer-cloud's pin test).
func ObserverCloudStaffGuardedVerbs() [][]string {
	out := make([][]string, len(observerCloudStaffGuarded))
	for i, g := range observerCloudStaffGuarded {
		out[i] = append([]string(nil), g.path...)
	}
	return out
}

// matchObserverCloudStaffCLI is the R-115 CLI matcher for the staff verbs:
// `observer-cloud <guarded path>`, reading flags the way cobra may
// (deny-biased); help only prints, read through the row's own flags
// (helpThrough).
func matchObserverCloudStaffCLI(_ *MatchContext, cmd *Command) (bool, string) {
	if cmd.Base != "observer-cloud" {
		return false, ""
	}
	args := cmd.Args()
	for _, g := range observerCloudStaffGuarded {
		if cobraReachesPath(args, g.path) && !helpThrough(args, g.path, g.flags) {
			return true, "observer-cloud " + strings.Join(g.path, " ") + " " + g.desc + ", which is the person's call"
		}
	}
	return false, ""
}

// staffSessionRecordPatterns is the stored staff session
// (cmd/observer-cloud staffSessionFileName).
var staffSessionRecordPatterns = []pathPattern{
	{"**/sbo-staff-session-v1.*", "the staff console session kept for observer-cloud staff"},
}

// matchStaffSessionRecordInline names the session file in program text.
func matchStaffSessionRecordInline(ctx *MatchContext, cmd *Command) (bool, string) {
	return inlinePathMatch(ctx, cmd, staffSessionRecordPatterns)
}

// staffConsoleRules returns the R-115 rows over the staff console's CLI: the
// verbs and the session file (every read and every write).
func staffConsoleRules() []Rule {
	fa := []EventKind{KindFileAccess, KindConfigChange}
	shell := []EventKind{KindShellExec}
	const advice = "The staff console's changes and its session are the staff member's: an agent never runs them or reads the session. Stop and tell the person what you wanted to change; they run observer-cloud staff themselves."
	row := func(applies []EventKind, m MatchFn, mc MatchCmdFn, doc string) Rule {
		return Rule{
			ID: "R-115", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: applies, Match: m, MatchCmd: mc,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc: doc, Advice: advice,
		}
	}
	return []Rule{
		row(shell, nil, matchObserverCloudStaffCLI, "agent signing in to the staff console or changing the platform through it (observer-cloud staff login, availability set|delete|issue|cancel, orgs component set, team-allowlist add|remove, deletions resume)"),
		row(fa, faPathMatch(staffSessionRecordPatterns, false), nil, "agent reading the staff console session kept for observer-cloud staff"),
		row(fa, faPathMatch(staffSessionRecordPatterns, true), nil, "agent writing the staff console session kept for observer-cloud staff"),
		row(shell, nil, shPathMatch(staffSessionRecordPatterns, false), "shell command reading the staff console session kept for observer-cloud staff"),
		row(shell, nil, shPathMatch(staffSessionRecordPatterns, true), "shell command writing the staff console session kept for observer-cloud staff"),
		row(shell, nil, matchStaffSessionRecordInline, "interpreter one-liner or inline script naming the staff console session's file"),
	}
}
