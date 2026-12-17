package policy

import (
	"slices"
	"strings"
	"sync"
)

// The Observer CLI's named verbs for the local dashboard's routes (T10b, web/CLI
// parity: cmd/observer dashverbs*.go) are another way to send the request the
// guard judges when it is a curl line. The guard's route rules (R-165's
// guardGrantRoutes, R-167's sandboxAllowRoutes, R-168's agentLaunchRoutes) read
// an HTTP client command, so a verb that sends the same request through the
// daemon would be a way round them: the daemon's routes check no caller of
// their own for these (the guard is the only check).
//
// Two forms are read as the curl line they send:
//
//   - `observer api <method> <path> [--data X]`, the generic caller: judged by
//     its route, whatever the route is, so a route added later is covered
//     with no row;
//   - a named verb in observerRouteVerbs (one row per verb whose route a rule
//     above guards): the same, with the method and route the verb declares.
//
// Both are judged by the same route matchers as the curl line (matchHTTPViews),
// so the verdict is the route's, body narrowing included (each --data is a
// body, and a named verb's field flag makes the body one the guard cannot
// read, GRD-3).
// The rows are data only: no verdict, no description. cmd/observer's
// TestEveryDashVerbIsAsGuardedAsItsRoute compares, for every dashVerb, the
// guard's verdict on the verb line with its verdict on curl to the route, so a
// verb on a guarded route with no row here fails there.

// observerRouteVerb is an Observer CLI verb that sends one dashboard route.
type observerRouteVerb struct {
	// path is the verb's subcommand path.
	path []string
	// method and route are what the verb sends; "{name}" segments are the
	// verb's positional arguments.
	method, route string
	// flags are the verb's own flags (cmd/observer dashVerb: dashVerbFlags
	// with the verb's field flags, and a flag its group lends it such as
	// terminals' --json), so its help is read the way its flag parser reads
	// it (helpThrough, A5): `guard policy set --content --help` saves a
	// policy whose content is "--help". cmd/observer
	// TestGuardVerbRowsHelpMatchesCobra pins each row's flags to its command.
	flags *cliFlags
}

// observerRouteVerbs are the named verbs whose route a guard rule reads. The
// verdict each gets is in its comment. The fork's `sdk apps approve`,
// `deny`, `allow` and `rm` have no row: the merge took rel's SDK app routes
// (POST mint, revoke and consent) and dropped theirs, so cmd/observer no
// longer offers those verbs (an `observer api` call to their old paths is
// still the /api/sdk/apps route row's).
var observerRouteVerbs = []observerRouteVerb{
	// R-165/deny
	{path: []string{"sdk", "apps", "revoke"}, method: "POST", route: "/api/sdk/apps/{id}/revoke", flags: dashVerbFlags(true, nil)},
	{path: []string{"sdk", "apps", "consent"}, method: "POST", route: "/api/sdk/apps/{id}/consent", flags: dashVerbFlags(false, nil)},
	{path: []string{"config", "backup", "restore"}, method: "POST", route: "/api/config/backup", flags: dashVerbFlags(true, nil)},
	{path: []string{"obs", "egress", "set"}, method: "POST", route: "/api/obs/egress/policy", flags: dashVerbFlags(true, []string{"--cooldown-seconds", "--mode"})},
	// R-168/ask
	{path: []string{"session", "launch"}, method: "POST", route: "/api/session/{id}/launch", flags: dashVerbFlags(false, []string{"--carry", "--fork-message", "--to"})},
	{path: []string{"session", "resume"}, method: "POST", route: "/api/session/{id}/resume", flags: dashVerbFlags(false, nil)},
	// R-165/deny
	{path: []string{"security", "scan", "reach", "run"}, method: "POST", route: "/api/security/reach/go-source/run", flags: dashVerbFlags(false, nil)},
	// R-165/deny: the fork's `security dast run` (T10b) sends the DAST run
	// route; the `security dast` CLI row leaves it to its subcommand (subs).
	{path: []string{"security", "dast", "run"}, method: "POST", route: "/api/security/dast/run", flags: dashVerbFlags(true, nil, "--insecure-tls")},
	// R-165/deny: Code security sorting's accept and run (lane S4); its
	// revoke only turns sorting off, but sits under the same prefix.
	{path: []string{"security", "triage", "accept"}, method: "POST", route: "/api/security/triage/accept", flags: dashVerbFlags(true, nil)},
	{path: []string{"security", "triage", "revoke"}, method: "POST", route: "/api/security/triage/revoke", flags: dashVerbFlags(false, nil)},
	{path: []string{"security", "triage", "stop"}, method: "POST", route: "/api/security/triage/stop", flags: dashVerbFlags(false, nil)},
	{path: []string{"security", "triage", "run"}, method: "POST", route: "/api/security/triage/run", flags: dashVerbFlags(true, nil)},
	// R-168/ask
	{
		path: []string{"security", "fix", "launch"}, method: "POST", route: "/api/security/fix/launch",
		flags: dashVerbFlags(true, []string{"--filter", "--finding", "--model", "--tool", "--upgrade-trial"}, "--sandbox"),
	},
	// R-168/ask: `security upgrade try` sends the Try this upgrade route;
	// its --agree is the person's tick, R-165's (upgradeTryFlags).
	{path: upgradeTryPath, method: "POST", route: "/api/security/upgrade/run", flags: &upgradeTryFlags},
	// R-168/ask: `security upgrade lookup` sends the lookup route.
	{path: []string{"security", "upgrade", "lookup"}, method: "POST", route: "/api/security/upgrade/lookup", flags: dashVerbFlags(true, []string{"--finding"})},
	// R-165/deny: Try this upgrade's result actions (result lane).
	{path: []string{"security", "upgrade", "branch"}, method: "POST", route: "/api/security/upgrade/result/branch", flags: dashVerbFlags(true, []string{"--id", "--name"})},
	{path: []string{"security", "upgrade", "apply"}, method: "POST", route: "/api/security/upgrade/result/apply", flags: dashVerbFlags(true, []string{"--id"})},
	{path: []string{"security", "upgrade", "forget"}, method: "POST", route: "/api/security/upgrade/result/forget", flags: dashVerbFlags(true, []string{"--id"})},
	{path: []string{"security", "upgrade", "pull-request"}, method: "POST", route: "/api/security/upgrade/result/pull-request", flags: dashVerbFlags(true, []string{"--branch", "--id"})},
	// R-165/deny
	{path: []string{"guard", "cloud", "set"}, method: "PUT", route: "/api/guard/cloud", flags: dashVerbFlags(true, nil, "--cloud-enabled", "--reputation-enabled")},
	{path: []string{"guard", "policy", "set"}, method: "PUT", route: "/api/guard/policy", flags: dashVerbFlags(true, []string{"--content"})},
	{path: []string{"guard", "policy", "set-project"}, method: "PUT", route: "/api/guard/policy/project", flags: dashVerbFlags(true, []string{"--content"})},
	{path: []string{"guard", "policy", "backup", "restore"}, method: "POST", route: "/api/guard/policy/backup", flags: dashVerbFlags(true, nil)},
	// R-167/deny
	{path: []string{"sandbox", "refusal-allow"}, method: "PUT", route: "/api/sandbox/refusals/allow", flags: dashVerbFlags(true, []string{"--id"})},
	// R-165/deny
	{path: []string{"terminals", "first-launch", "consent"}, method: "POST", route: "/api/terminal/first-launch", flags: dashVerbFlags(true, []string{"--changes", "--folder"}, "--json")},
	{path: []string{"terminals", "installs", "forget"}, method: "POST", route: "/api/terminal/installs/forget", flags: dashVerbFlags(true, []string{"--record-id"}, "--json")},
	{path: []string{"terminals", "policy", "set"}, method: "PUT", route: "/api/terminal/policy", flags: dashVerbFlags(true, nil, "--json")},
	{path: []string{"terminals", "tool-paths", "set"}, method: "PUT", route: "/api/launch/tool-paths", flags: dashVerbFlags(true, nil, "--json")},
	{path: []string{"terminals", "ssh-profiles", "set"}, method: "PUT", route: "/api/terminal/ssh/profiles", flags: dashVerbFlags(true, nil, "--json")},
	{path: []string{"sandbox", "strace", "set"}, method: "POST", route: "/api/terminal/sandbox/ptrace-seize", flags: dashVerbFlags(true, nil, "--enabled")},
	{path: []string{"sandbox", "readopt-end"}, method: "POST", route: "/api/terminal/sandbox/readopt/end", flags: dashVerbFlags(true, nil)},
	{path: []string{"sandbox", "hosted", "key-source"}, method: "POST", route: "/api/terminal/sandbox/hosted/key-sources", flags: dashVerbFlags(true, nil, "--on")},
	{path: []string{"sandbox", "returns", "branch"}, method: "POST", route: "/api/terminal/sandbox/returns/branch", flags: dashVerbFlags(true, nil)},
	{path: []string{"sandbox", "returns", "remove-diff"}, method: "POST", route: "/api/terminal/sandbox/returns/remove-diff", flags: dashVerbFlags(true, nil)},
	{path: []string{"sandbox", "returns", "remove-copy"}, method: "POST", route: "/api/terminal/sandbox/returns/remove-copy", flags: dashVerbFlags(true, nil)},
	{path: []string{"sandbox", "returns", "remove-safe-copies"}, method: "POST", route: "/api/terminal/sandbox/returns/remove-safe-copies", flags: dashVerbFlags(true, nil)},
	{path: []string{"sandbox", "sandhold", "connect-cancel"}, method: "POST", route: "/api/terminal/sandbox/sandhold/connect/cancel", flags: dashVerbFlags(true, nil)},
	// A5: the fork's verb for rel's Use SandHold undo route (its fingerprint
	// argument is a body field), which had no row.
	{path: []string{"sandbox", "sandhold", "use-undo"}, method: "POST", route: "/api/terminal/sandbox/sandhold/use/undo", flags: dashVerbFlags(true, nil)},
	{path: []string{"update", "auto-apply", "set"}, method: "PUT", route: "/api/update/auto-apply", flags: dashVerbFlags(true, nil, "--auto-apply")},
	// R-165 and R-167 read the body (--data)
	{path: []string{"sandbox", "config", "set"}, method: "PUT", route: "/api/terminal/sandbox/config", flags: dashVerbFlags(true, nil)},
	// R-165/deny (GRD-S2, v1.49.2 lane GUARD): the Remote settings' verbs
	// that open access. `standing-terminal revoke` only closes it, and the
	// status verbs only read.
	{path: []string{"remote", "add-device"}, method: "POST", route: "/api/remote/add-device", flags: dashVerbFlags(true, nil)},
	{path: []string{"remote", "allow-terminal"}, method: "POST", route: "/api/remote/allow-terminal", flags: dashVerbFlags(true, nil, "--allow")},
	{path: []string{"remote", "allow-terminal-view"}, method: "POST", route: "/api/remote/allow-terminal-view", flags: dashVerbFlags(true, nil, "--allow")},
	{path: []string{"remote", "allow-takeover"}, method: "POST", route: "/api/remote/allow-remote-takeover", flags: dashVerbFlags(true, nil, "--allow")},
	{path: []string{"remote", "revoke-standing-on-takeover"}, method: "POST", route: "/api/remote/standing-revoke-on-takeover", flags: dashVerbFlags(true, nil, "--revoke")},
	{path: []string{"remote", "standing-terminal", "mint"}, method: "POST", route: "/api/remote/standing-terminal/mint", flags: dashVerbFlags(true, nil)},
	{path: []string{"remote", "tailscale", "serve"}, method: "POST", route: "/api/remote/tailscale/serve", flags: dashVerbFlags(true, nil)},
	{path: []string{"remote", "tailscale", "operator-grant"}, method: "POST", route: "/api/remote/tailscale/operator-grant", flags: dashVerbFlags(true, nil)},
	{path: []string{"remote", "tailscale", "login"}, method: "POST", route: "/api/remote/tailscale/login", flags: dashVerbFlags(true, nil)},
	{path: []string{"remote", "tailscale", "install"}, method: "POST", route: "/api/remote/tailscale/install", flags: dashVerbFlags(true, nil)},
}

// apiCallFlags are the flags of `observer api <method>` (cmd/observer
// newAPIMethodCmd: -o/--output, --data on a write, --yes on delete) and of
// `observer api routes` (--json) beyond observerValueFlags (their --config).
// A flag one method lacks is refused by pflag, so reading the union as every
// method's runs nothing that was read as help (A5).
var apiCallFlags = cliFlags{value: setOf("-o", "--output", "--data"), boolean: setOf("--yes", "--json")}

// observerRouteHost is the loopback address the synthesised curl line names;
// any loopback spelling reads as this machine's dashboard.
const observerRouteHost = "http://127.0.0.1:8820"

// apiMethods are the methods `observer api` takes.
var apiMethods = setOf("GET", "POST", "PUT", "PATCH", "DELETE")

// routeView is one HTTP client command an Observer CLI line sends: a
// synthesised curl line, and how the verdict names it.
type routeView struct {
	cmd *Command
	via string
}

// observerRouteViews returns the curl lines an Observer CLI command line
// sends to the local dashboard (see above), nil when it is neither form. A
// line that asks a form for help only sends nothing, read through that
// form's own flags (helpThrough, A5): a flag that takes a value takes a help
// word after it as that value, so `-q --help=1` sends the request.
func observerRouteViews(cmd *Command) []routeView {
	args, ok := observerArgs(cmd)
	if !ok {
		return nil
	}
	var views []routeView
	bodies := observerDataBodies(args)
	if cobraReachesPath(args, []string{"api"}) && !helpThrough(args, []string{"api"}, apiCallFlags) {
		views = append(views, observerAPIViews(cmd, args, bodies)...)
	}
	for _, v := range observerRouteVerbs {
		if !cobraReachesPath(args, v.path) || helpThrough(args, v.path, *v.flags) {
			continue
		}
		verbBodies := bodies
		if setsRouteVerbField(args, *v.flags) {
			// A field flag adds a member to the body the verb sends
			// (cmd/observer buildRequest merges the fields into --data),
			// which the guard does not build: the body is read as one it
			// cannot read, which may lower (GRD-3).
			verbBodies = []routeBody{{data: "@-", has: true}}
		}
		route := v.route
		for {
			open := strings.IndexByte(route, '{')
			if open < 0 {
				break
			}
			end := strings.IndexByte(route[open:], '}')
			if end < 0 {
				break
			}
			route = route[:open] + "x" + route[open+end+1:]
		}
		for _, b := range verbBodies {
			views = append(views, routeView{cmd: curlView(cmd, v.method, route, b.data, b.has), via: "observer " + strings.Join(v.path, " ")})
		}
	}
	return views
}

// routeBody is one body an Observer CLI line may send: data is the --data
// value (JSON, @file or - for stdin) when has is set.
type routeBody struct {
	data string
	has  bool
}

// observerDataBodies returns every body an Observer CLI line may send, one
// per --data before "--" (GRD-3: pflag keeps the last of a repeated --data,
// so judging only the first let `--data '{}' --data '{"apply":true}'`
// through); each is judged, and the line is held when any is. A line with
// no --data sends one body the verb builds (no -d on the curl view). A
// --data that is another flag's value is read as a body too (deny-biased:
// one more view to judge).
func observerDataBodies(args []string) []routeBody {
	var out []routeBody
	for i, a := range args {
		if a == "--" {
			break
		}
		if a == "--data" && i+1 < len(args) {
			out = append(out, routeBody{data: args[i+1], has: true})
		}
		if v, ok := strings.CutPrefix(a, "--data="); ok {
			out = append(out, routeBody{data: v, has: true})
		}
	}
	if len(out) == 0 {
		out = []routeBody{{}}
	}
	return out
}

// routeVerbCommonFlags are the flags a named dashboard verb has whatever its
// fields (dashVerbFlags: -q/--query, --data, --yes; terminals' --json):
// none adds a body member.
var routeVerbCommonFlags = setOf("-q", "--query", "--data", "--yes", "--json")

// setsRouteVerbField reports whether args set one of a named verb's field
// flags (its flags f beyond routeVerbCommonFlags), each of which cmd/observer
// buildRequest merges into the body as a member. Any dash word naming one
// counts, a flag's value included (deny-biased).
func setsRouteVerbField(args []string, f cliFlags) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		name, _, _ := strings.Cut(a, "=")
		if routeVerbCommonFlags[name] {
			continue
		}
		if f.value[name] || f.boolean[name] {
			return true
		}
	}
	return false
}

// observerAPIViews reads `observer api <method> <path>` on every way cobra
// could resolve the line to `api` (cobraReadings), its operands read with
// api's own flags (cliOperands with apiCallFlags: -o/--output, --config and
// --data take their value, which is never a method or a path). Every operand
// that is a method other than GET makes the line a write with that method
// (GRD-1: the first method-like word used to win, and a flag was skipped
// without its value, so in `api -o get put /api/guard/policy` the guard read
// a GET where cobra gives -o the word get and sends the PUT); every operand
// that starts with "/" is a path. Only GET is a read. No method is read as a
// write: the generic caller's writes are deny-biased, like a curl line whose
// method cannot be read. A line with more ways than cobraReadings returns
// adds every word cliWords reads (deny-biased).
func observerAPIViews(cmd *Command, args []string, bodies []routeBody) []routeView {
	rests, complete := cobraReadings(args, []string{"api"})
	var operands []string
	for _, r := range rests {
		operands = append(operands, cliOperands(r, apiCallFlags)...)
	}
	if !complete {
		operands = append(operands, cliWords(args)...)
	}
	read := false
	var methods, paths []string
	for _, w := range operands {
		switch m := strings.ToUpper(w); {
		case m == "GET":
			read = true
		case apiMethods[m]:
			if !slices.Contains(methods, m) {
				methods = append(methods, m)
			}
		case strings.HasPrefix(w, "/") && !slices.Contains(paths, w):
			paths = append(paths, w)
		case strings.ContainsAny(w, "$`"), w == "" && len(cmd.lostArgs) > 0:
			// A path operand the shell expands or a substitution gives
			// (`observer api post "$P"`, `"$(echo /api/guard/approvals)"`):
			// the CLI only reaches the local dashboard, so it is read as
			// an expanded dashboard path, which is any route (v1.49.2
			// lane 3, V1492-GUARD-30).
			if w == "" {
				w = "$SUBSTITUTION"
			}
			if p := "/" + w; !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
	}
	if len(methods) == 0 {
		if read {
			return nil
		}
		methods = []string{"POST"}
	}
	var views []routeView
	for _, m := range methods {
		for _, p := range paths {
			for _, b := range bodies {
				views = append(views, routeView{cmd: curlView(cmd, m, p, b.data, b.has), via: "observer api " + strings.ToLower(m)})
			}
		}
	}
	return views
}

// cliOperands returns the operands in rest, the arguments a command parses
// (one cobraReadings way), read with the command's own flags f the way
// flagsHelp reads them: a flag that takes a value (f.value,
// observerValueFlags, the root's) with no "=" takes the next argument,
// whatever it is; any other flag takes none, so the word after a flag the
// command does not declare (on which pflag refuses the line) is read as an
// operand (deny-biased: one more word to judge); after "--" every argument
// is an operand.
func cliOperands(rest []string, f cliFlags) []string {
	var out []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			return append(out, rest[i+1:]...)
		}
		if len(a) < 2 || a[0] != '-' {
			out = append(out, a)
			continue
		}
		if name, _, hasVal := strings.Cut(a, "="); !hasVal && (f.value[name] || observerValueFlags[name] || observerRootFlags.value[name]) {
			i++
		}
	}
	return out
}

// curlView is the curl line that sends method and route (with data as its
// body when the CLI line gave one; a body the matchers cannot read, @file or -,
// reads as a body that may lower, as it does on a curl line). It starts with
// -q because the Observer CLI's HTTP client reads no curl config file
// (curlSkipsConfig), and with --noproxy '*' because it never sends a loopback
// request through a proxy (curlRefusesProxies): what the CLI line spells is
// what it sends.
func curlView(from *Command, method, route, data string, hasData bool) *Command {
	argv := []string{"curl", "-q", "--noproxy", "*", "-X", method}
	if hasData {
		argv = append(argv, "-d", data)
	}
	argv = append(argv, observerRouteHost+route)
	return &Command{Base: "curl", Argv: argv, Raw: strings.Join(argv, " "), Dialect: from.Dialect, Depth: from.Depth, hadSub: from.hadSub}
}

// matchHTTPViews judges cmd with one, then every curl line cmd sends as an
// Observer CLI line (observerRouteViews).
func matchHTTPViews(cmd *Command, one func(*Command) (bool, string)) (bool, string) {
	if ok, why := one(cmd); ok {
		return true, why
	}
	for _, v := range observerRouteViews(cmd) {
		if ok, why := one(v.cmd); ok {
			return true, v.via + " sends " + why
		}
	}
	return false, ""
}

// remoteWriteDesc is what a registered remote write verb does, for the verdict.
const remoteWriteDesc = "changes your organization or your Observer Cloud account with the credential stored on this machine, which is the person's call"

// RemoteVerb is one Observer CLI verb of a remote service's console.
type RemoteVerb struct {
	// Path is the full subcommand path from the root, e.g.
	// {"org-console", "members", "create"}.
	Path []string
	// Write: the verb changes the service (anything but a read).
	Write bool
	// ValueFlags and BoolFlags are the verb's own flags, every spelling
	// ("--output", "-o"): those that take a value and those that take none
	// (pflag's NoOptDefVal). The CLI fills them from the verb's cobra
	// command, so its help is read the way its flag parser reads it
	// (helpThrough, A5): in `members deactivate x --yes -o --help` the -o
	// takes --help as the file it writes the answer to, and the verb runs.
	// A verb registered without them reads any flag before a help flag as
	// one it does not declare (not help, deny-biased).
	ValueFlags, BoolFlags []string
}

// flags returns the verb's flags as the help reading takes them.
func (v RemoteVerb) flags() cliFlags {
	return cliFlags{value: setOf(v.ValueFlags...), boolean: setOf(v.BoolFlags...)}
}

// remoteVerbs are the Observer CLI verbs of the remote consoles (the org
// server's, Observer Cloud's) by group, reads and writes both. A write changes
// the organization or the account with the member's or the device's credential
// kept on this machine. Unlike a dashboard verb it has no local route a guard
// rule reads, and the service applies the member's permission, so the guard
// asks what the verb is, not what the route is. The CLI registers its own verb
// tables when it builds its command tree (cmd/observer: installOrgConsoleVerbs,
// installCloudAccountVerbs), so the list is the tree's and a verb added later is
// covered with no row. An agent that runs one is using a credential the person
// left for themselves (precedent: the `observer aigateway` writes, R-165's
// family). The reads are listed too: a read verb whose path extends a write
// verb's (`updates rollouts get` under `updates rollouts`) is the longer verb,
// as cobra resolves it.
var remoteVerbs struct {
	mu     sync.RWMutex
	groups map[string][]RemoteVerb
}

// RegisterRemoteVerbs sets the verbs of one remote console group (a root
// command such as "org-console"), replacing the group's earlier registration.
// nil clears the group.
func RegisterRemoteVerbs(group string, verbs []RemoteVerb) {
	remoteVerbs.mu.Lock()
	defer remoteVerbs.mu.Unlock()
	if remoteVerbs.groups == nil {
		remoteVerbs.groups = map[string][]RemoteVerb{}
	}
	if len(verbs) == 0 {
		delete(remoteVerbs.groups, group)
		return
	}
	remoteVerbs.groups[group] = verbs
}

// remoteWriteVerbFor returns the registered remote write verb an Observer CLI
// argument list runs: the longest verb the arguments reach (flags read the way
// cobra may, deny-biased), a write on a tie. Help only prints, read through
// the verb's own flags (helpThrough).
func remoteWriteVerbFor(args []string) ([]string, bool) {
	remoteVerbs.mu.RLock()
	defer remoteVerbs.mu.RUnlock()
	for group, verbs := range remoteVerbs.groups {
		if !cobraReachesPath(args, []string{group}) {
			continue
		}
		var best *RemoteVerb
		for i := range verbs {
			v := &verbs[i]
			if !cobraReachesPath(args, v.Path) {
				continue
			}
			if best == nil || len(v.Path) > len(best.Path) || (len(v.Path) == len(best.Path) && v.Write) {
				best = v
			}
		}
		if best != nil && best.Write && !helpThrough(args, best.Path, best.flags()) {
			return best.Path, true
		}
	}
	return nil, false
}
