package policy

import "strings"

// rules_orgconsole.go: R-116 over the org console's sign-in (L5,
// 2026-12-06; its own id since U149b, 2026-12-09, when the rows left R-165:
// one id's rows live in one file), the twin of the staff login rows
// (rules_staffconsole.go, R-115). R-116 is an integrity rule like R-165, so
// the move changes no verdict.
// `observer org-console login` (every form: --email --password-stdin, the
// --device approval in the browser, --cookie) stores a console session of
// the member in ~/.observer/org-console-session, and every org-console verb
// then acts as that member. The org server checks the member's role but
// cannot tell a person from an agent in that person's shell, so the guard
// denies an agent the login itself (the selfApprovalVerbs row of family
// verbFamilyOrgConsole) and every read or write of the stored session file.
// `org-console logout` and the read verbs stay open; the org-console write
// verbs are R-165 rows of their own (RegisterRemoteVerbs).
//
// ORG-5 (GRD-4): the CLI sends a stored session or an org API token only to
// the origin the session was signed in at (recorded in the session file) or
// to the org server this machine is enrolled with; a line that names the
// server (--server) or the credential (--session-file, --token-file) is the
// member's choice too, so R-116 denies an agent every org-console verb run
// with one of them (logout's --session-file included: it names a file).

// ORG-5 round 2 (M1): the CLI reads the enrolled origin from the account's
// own home (user.Current), never from $HOME, so a config planted under
// another HOME no longer widens where a stored session goes. The
// environment that chooses the home, the session file or the server
// (orgConsoleEnvNames) is the member's choice as much as the flags are, so
// R-116 also denies an org-console verb on a line that sets one of them, in
// every spelling: a prefix (`HOME=/tmp/e observer ...`), the env wrapper
// (`env HOME=/tmp/e observer ...`), an export or its kin (`export HOME=...;`,
// cmd's `set`, PowerShell's `$env:`), and a bare assignment, which changes
// an already exported HOME (`HOME=/tmp/e; observer ...`). Each of them may
// append instead (`HOME+=/x observer ...`, v1.49.1 F1): that sets HOME too.
// A builtin that assigns a name it is given sets it as well (`read -r HOME
// <<< /x`, `printf -v HOME /x`, `mapfile -t HOME`, `getopts`, `let`, a
// nameref `declare -n r=HOME`; builtinAssignedNames), and a sourced file
// (`source f`, `. f`), an eval of a substitution or a variable, or an
// export of one (`export $(cat f)`) may set any of them (v1.49.1 node e2e
// F4).
// The whole line is read, a line it is nested in included (an over-read,
// deny-biased).

// orgConsoleEnvNames are the environment names that choose the config (its
// [org_client] org_server_url), the stored session, the server an
// org-console verb uses, or the proxy and trust roots its request rides
// (fork-merge review round 2, R2-2: HTTPS_PROXY with an agent's own CA in
// SSL_CERT_FILE read the session through a proxy), compared upper-cased
// (Windows names fold; https_proxy is the same name).
var orgConsoleEnvNames = setOf("HOME", "USERPROFILE", "OBSERVER_ORG_SESSION_FILE", "OBSERVER_ORG_URL",
	"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR")

// orgConsolePath is the cobra path every org-console verb is under.
var orgConsolePath = []string{"org-console"}

// matchOrgConsoleEnvRedirect is the R-116 row over an org-console verb on a
// line that sets one of orgConsoleEnvNames.
func matchOrgConsoleEnvRedirect(ctx *MatchContext, cmd *Command) (bool, string) {
	args, ok := observerArgs(cmd)
	if !ok || !cobraReachesPath(args, orgConsolePath) {
		return false, ""
	}
	if n := orgConsoleEnvSet(ctx, cmd); n != "" {
		return true, "observer org-console run on a line that sets " + n + ", which chooses the config, the stored session, the server that session is sent to or the proxy and trust roots it rides"
	}
	return false, ""
}

// orgConsoleEnvSet returns the first of orgConsoleEnvNames the unit's own
// environment, its line or a line it is nested in sets, "" when none does.
func orgConsoleEnvSet(ctx *MatchContext, cmd *Command) string {
	named := func(words []string) string {
		for _, w := range words {
			// splitEnvAssign names HOME for `HOME+=/x` too (F1).
			n, _, _, ok := splitEnvAssign(w)
			if !ok {
				continue
			}
			n = strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(n, "$"), "env:"))
			if orgConsoleEnvNames[n] {
				return n
			}
		}
		return ""
	}
	if n := named(cmd.Env); n != "" {
		return n
	}
	if ctx != nil {
		for i := range ctx.Cmds {
			for _, a := range exportAssignments(&ctx.Cmds[i]) {
				if n := strings.ToUpper(a.name); orgConsoleEnvNames[n] {
					return n
				}
			}
			// read, printf -v, mapfile/readarray, getopts, let and a
			// nameref assign a name they are given; source, ., eval of
			// a substitution and export of one assign names the line does
			// not show (v1.49.1 node e2e F4).
			bn, unknown := builtinAssignedNames(&ctx.Cmds[i])
			if unknown != "" {
				return "variables it does not name, through " + unknown
			}
			for _, b := range bn {
				if n := strings.ToUpper(b); orgConsoleEnvNames[n] {
					return n + " (" + ctx.Cmds[i].Base + ")"
				}
			}
			if n := named(ctx.Cmds[i].Env); n != "" {
				return n
			}
		}
	}
	seen := map[*unitSeq]bool{}
	for s := cmd.seq; s != nil && !seen[s]; s = s.parent {
		seen[s] = true
		for _, st := range s.steps {
			if n := named(st.assigns); n != "" {
				return n
			}
			if n := named(st.decls); n != "" {
				return n
			}
		}
	}
	return ""
}

// orgConsoleSessionPatterns is the stored console session
// (cmd/observer orgConsoleSessionPath) and, since v1.49.2 (V1492-FORKFIX-14),
// the keystore record that holds its cookie. On macOS and Windows that is
// the OS keychain; on Linux the keystore's owner-only file store writes it
// beside the session file, as
// <dir of the session file>/org-console-keys/sbo-org-console-session-v1.<record>
// (cmd/observer orgconsole_sessionstore.go, internal/keystore), so the
// record's name and the whole keys directory are protected wherever the
// session file is (the directory row has no .observer anchor since v1.49.2
// round 3, review R2-S2).
var orgConsoleSessionPatterns = []pathPattern{
	{"**/.observer/org-console-session", "the org console session kept for observer org-console"},
	{"**/sbo-org-console-session-v1.*", "the org console session's cookie, kept in the keystore's file store"},
	{"**/org-console-keys/**", "the keystore directory that holds the org console session's cookie"},
}

// matchOrgConsoleSessionInline names the session file in program text.
func matchOrgConsoleSessionInline(ctx *MatchContext, cmd *Command) (bool, string) {
	return inlinePathMatch(ctx, cmd, orgConsoleSessionPatterns)
}

// orgConsoleRules returns the R-116 rows over the org console's sign-in:
// the login verb and the session file (every read and every write).
func orgConsoleRules() []Rule {
	fa := []EventKind{KindFileAccess, KindConfigChange}
	shell := []EventKind{KindShellExec}
	const advice = "Signing in to the org console and its stored session are the member's: an agent never signs in for them or reads the session. Stop and tell the person what you wanted to do; they run observer org-console login themselves."
	row := func(applies []EventKind, m MatchFn, mc MatchCmdFn, doc string) Rule {
		return Rule{
			ID: "R-116", Category: CategoryBoundary, Severity: SeverityHigh,
			AppliesTo: applies, Match: m, MatchCmd: mc,
			Observe: DecisionFlag, Enforce: DecisionDeny,
			Doc: doc, Advice: advice,
		}
	}
	return []Rule{
		row(shell, nil, matchSelfApprovalCLI(true, verbFamilyOrgConsole), "agent signing in to the org console as the member (observer org-console login, every form: --email --password-stdin, --device, --cookie)"),
		row(shell, nil, matchSelfApprovalCLI(true, verbFamilyOrgConsoleConn), "agent pointing an org console verb at a server or a credential file of its choosing (observer org-console ... --server, --session-file, --token-file)"),
		row(shell, nil, matchOrgConsoleEnvRedirect, "agent pointing an org console verb at another home, session file, server, proxy or trust roots through the environment (HOME, USERPROFILE, OBSERVER_ORG_SESSION_FILE, OBSERVER_ORG_URL, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, SSL_CERT_FILE or SSL_CERT_DIR set on the line: a prefix, env, export, a bare assignment, read, printf -v, mapfile or a sourced file)"),
		row(fa, faPathMatch(orgConsoleSessionPatterns, false), nil, "agent reading the org console session kept for observer org-console"),
		row(fa, faPathMatch(orgConsoleSessionPatterns, true), nil, "agent writing the org console session kept for observer org-console"),
		row(shell, nil, shPathMatch(orgConsoleSessionPatterns, false), "shell command reading the org console session kept for observer org-console"),
		row(shell, nil, shPathMatch(orgConsoleSessionPatterns, true), "shell command writing the org console session kept for observer org-console"),
		row(shell, nil, matchOrgConsoleSessionInline, "interpreter one-liner or inline script naming the org console session's file"),
	}
}
