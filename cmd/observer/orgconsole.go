package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// orgconsole.go is `observer org-console`: the org server's web console
// (web2, the browser app `observer-org serve` serves to members and admins)
// as CLI verbs (T10b web/CLI parity, 2026-12-06).
//
// This is a different surface from `observer-org`: that binary is the server
// operator's tool on the server host (direct database and config access),
// while the console is used remotely by members with their own role. So the
// console's CLI is a remote client that signs in as the member and calls the
// very routes the console's pages call, with the member's own permission:
//
//   - an org API token (`Authorization: Bearer sbo-at-...`, minted on the
//     console's API tokens page): scoped, for automation. The server narrows
//     it to its scopes and keeps whole-admin and step-up-covered writes on
//     the session gate, so those answer 401/403 to a token by design;
//   - a console session: `org-console login` signs in on the local
//     (email + password) rail, or stores a browser session cookie for an SSO
//     rail (`login --cookie`). A session is the browser's own credential, so
//     every route answers exactly as it does in the browser.
//
// Every route in orgconsole_routes.go is one verb, named from the route
// (orgConsoleVerbWords): the path's fixed segments, then an action word for
// the method (get/show for a read, create for a POST to a listed
// collection, set for PUT, update for PATCH, delete for DELETE, run for a
// POST on one item; a POST to an action path is named by the action
// itself). Path parameters are positional arguments in route order.
// TestOrgConsoleWebCLIParity fails when the server mounts a console route
// with no row, or a row names a route it no longer mounts.
//
//   - a device session: `org-console login --device` (L3) has the member
//     approve a code in the console in the browser, for any rail (SSO
//     included); the server hands over a console session of theirs once.
//
// Exit codes: dashExitCodesHelp (docs/cli-web-parity.md): the status on
// stderr, the body on stdout.

// orgConsoleVerb is one console route as a CLI verb.
type orgConsoleVerb struct {
	Method string
	Route  string
	// Words is the cobra path under `org-console`.
	Words []string
	// Params are the route's path parameters, in order ("x..." keeps its
	// slashes).
	Params []string
}

// orgConsoleDestructiveWords mark a route whose page asks before acting: a
// verb whose route carries one of them (or any DELETE) needs --yes.
var orgConsoleDestructiveWords = map[string]bool{
	"revoke": true, "revoke-all": true, "revoke-others": true, "revoke-sessions": true, "delete": true, "purge": true,
	"rotate": true, "deactivate": true, "suspend": true, "reset": true, "wipe": true, "retire": true, "remove": true,
	"disable": true, "break-glass": true, "kill": true, "drain": true, "reject": true, "deny": true, "erase": true,
	"rekey": true, "discard": true, "uninstall": true, "decommission": true, "force": true, "terminate": true,
	"revoke-all-sessions": true, "rollback": true, "restore": true, "import": true, "reset-version": true,
}

// Destructive reports whether the verb needs --yes.
func (v orgConsoleVerb) Destructive() bool {
	if v.Method == http.MethodDelete {
		return true
	}
	for _, s := range strings.Split(v.Route, "/") {
		if orgConsoleDestructiveWords[s] {
			return true
		}
	}
	return false
}

// orgConsoleSegments splits a console route into its fixed words (the
// /api/org prefix dropped, /api/setup kept as "setup") and its parameters,
// and reports whether the route ends with a parameter.
func orgConsoleSegments(route string) (statics, params []string, endsParam bool) {
	p := strings.TrimPrefix(route, "/api/org/")
	if strings.HasPrefix(route, "/api/setup/") {
		p = "setup/" + strings.TrimPrefix(route, "/api/setup/")
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			params = append(params, strings.TrimSuffix(strings.Trim(s, "{}"), "..."))
			endsParam = true
			continue
		}
		statics = append(statics, s)
		endsParam = false
	}
	return statics, params, endsParam
}

var (
	orgConsoleVerbsOnce sync.Once
	orgConsoleVerbList  []orgConsoleVerb
)

// orgConsoleVerbs names every row of orgConsoleRoutes (see the file comment
// for the rule). The naming is a pure function of the table, so a verb's
// name changes only when the server's route does.
func orgConsoleVerbs() []orgConsoleVerb {
	orgConsoleVerbsOnce.Do(func() { orgConsoleVerbList = nameOrgConsoleVerbs(orgConsoleRoutes) })
	return orgConsoleVerbList
}

// nameOrgConsoleVerbs applies the naming rule to a route table.
func nameOrgConsoleVerbs(routes []string) []orgConsoleVerb {
	methodsAt := map[string]map[string]bool{}
	for _, r := range routes {
		m, p, _ := strings.Cut(r, " ")
		st, _, _ := orgConsoleSegments(p)
		k := strings.Join(st, " ")
		if methodsAt[k] == nil {
			methodsAt[k] = map[string]bool{}
		}
		methodsAt[k][m] = true
	}
	out := make([]orgConsoleVerb, 0, len(routes))
	bare := map[int]bool{} // POSTs named by their action segment alone
	for _, r := range routes {
		m, p, _ := strings.Cut(r, " ")
		st, params, endsParam := orgConsoleSegments(p)
		action := ""
		switch m {
		case http.MethodGet:
			action = "get"
			if endsParam {
				action = "show"
			}
		case http.MethodDelete:
			action = "delete"
		case http.MethodPut:
			action = "set"
		case http.MethodPatch:
			action = "update"
		case http.MethodPost:
			switch {
			case endsParam:
				action = "run"
			case methodsAt[strings.Join(st, " ")][http.MethodGet]:
				action = "create"
			}
		}
		words := append([]string(nil), st...)
		if action != "" {
			words = append(words, action)
		} else {
			bare[len(out)] = true
		}
		out = append(out, orgConsoleVerb{Method: m, Route: p, Words: words, Params: params})
	}
	// A bare action name that is also a group (another verb lives under it)
	// takes "create" (a POST to a collection), or "run" when that name is
	// taken, so a command is never both a leaf and a group.
	for changed := true; changed; {
		changed = false
		groups, taken := map[string]bool{}, map[string]bool{}
		for _, v := range out {
			taken[strings.Join(v.Words, " ")] = true
			for i := 1; i < len(v.Words); i++ {
				groups[strings.Join(v.Words[:i], " ")] = true
			}
		}
		for i := range out {
			name := strings.Join(out[i].Words, " ")
			if !bare[i] || !groups[name] {
				continue
			}
			suffix := "create"
			if taken[name+" create"] {
				suffix = "run"
			}
			out[i].Words = append(out[i].Words, suffix)
			bare[i] = false
			changed = true
		}
	}
	return out
}

// orgConsoleFlags are one verb's flag values.
type orgConsoleFlags struct {
	server      string
	tokenFile   string
	sessionFile string
	configPath  string
	data        string
	fields      []string
	rawFields   []string
	query       []string
	outPath     string
	yes         bool
}

// addOrgConsoleConnFlags registers the connection flags every verb takes.
func addOrgConsoleConnFlags(cmd *cobra.Command, fl *orgConsoleFlags) {
	f := cmd.Flags()
	f.StringVar(&fl.server, "server", "", "org server base URL (default $OBSERVER_ORG_URL, then org_client.org_server_url in config.toml)")
	f.StringVar(&fl.tokenFile, "token-file", "", "file holding an org API token sbo-at-... (default $OBSERVER_ORG_TOKEN)")
	f.StringVar(&fl.sessionFile, "session-file", "", "console session file written by 'observer org-console login' (default ~/.observer/org-console-session)")
	f.StringVar(&fl.configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
}

// orgConsoleConn is a resolved server and credential.
type orgConsoleConn struct {
	base   string
	token  string
	cookie *http.Cookie
}

// orgConsoleSessionPath is the default session file.
func orgConsoleSessionPath() string {
	if p := strings.TrimSpace(os.Getenv("OBSERVER_ORG_SESSION_FILE")); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".observer", "org-console-session")
}

// orgConsoleBase resolves the server URL; an http URL is refused unless it
// is loopback (a token or session cookie never crosses the network in clear).
func orgConsoleBase(fl *orgConsoleFlags) (string, error) {
	base := strings.TrimSpace(fl.server)
	if base == "" {
		base = strings.TrimSpace(os.Getenv("OBSERVER_ORG_URL"))
	}
	if base == "" {
		if cfg, err := loadConfigFile(fl.configPath); err == nil {
			base = strings.TrimSpace(cfg.OrgClient.OrgServerURL)
		}
	}
	if base == "" {
		return "", usagef("no org server: pass --server, set OBSERVER_ORG_URL, or enrol this machine")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", usagef("--server %q is not an http(s) URL", base)
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", usagef("--server %q is plain http to a non-loopback host; use https", base)
		}
	}
	return strings.TrimRight(base, "/"), nil
}

// orgConsoleOrigin returns the origin of an org server URL, the part a
// credential is bound to: scheme://host[:port], scheme and host lower-case,
// the scheme's default port left out.
func orgConsoleOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("%q is not an http(s) URL", raw)
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host, nil
}

// orgConsoleAccountHome is the home directory of the account running the
// CLI, from the operating system's account record, never $HOME or
// %USERPROFILE%: a caller can set those for one line, and with them the
// config.toml the enrolled server is read from. Tests replace it.
var orgConsoleAccountHome = func() (string, error) {
	return orgConsoleRecordHome(runtime.GOOS, user.Current, user.LookupId)
}

// orgConsoleRecordHome reads the home directory from the account record.
// Outside Windows it reads the record by uid (lookupID), because Go's
// cgo-free user.Current falls back to $HOME when the account has no
// /etc/passwd entry (an LDAP or SSSD account, a container's arbitrary uid),
// and a lookup by id never does. No record means no enrolled server: the
// session then goes only to the origin it records (fail closed). On Windows
// user.Current reads the profile directory from the process token, not
// %USERPROFILE%.
func orgConsoleRecordHome(goos string, current func() (*user.User, error), lookupID func(string) (*user.User, error)) (string, error) {
	u, err := current()
	if err != nil {
		return "", err
	}
	if goos != "windows" {
		if u, err = lookupID(u.Uid); err != nil {
			return "", fmt.Errorf("the account record cannot be read: %w", err)
		}
	}
	if strings.TrimSpace(u.HomeDir) == "" {
		return "", errors.New("the account record names no home directory")
	}
	return u.HomeDir, nil
}

// orgConsoleEnrolledURL is the org server this machine is enrolled with
// (org_client.org_server_url in the config.toml under the account's own
// home), "" when it is not enrolled or that home cannot be found. It reads
// neither a --config the line names, nor a config.toml under a $HOME or
// %USERPROFILE% the line sets, nor the OBSERVER_<SECTION>_<KEY> environment
// overlay: the binding below must not follow a file or a variable a caller
// chooses (ORG-5). Tests replace it.
var orgConsoleEnrolledURL = func() string {
	home, err := orgConsoleAccountHome()
	if err != nil {
		return ""
	}
	cfg, err := config.Load(config.LoadOptions{
		GlobalPath:        filepath.Join(home, ".observer", "config.toml"),
		Env:               func(string) string { return "" },
		GovernanceSidecar: config.NoGovernanceSidecar,
	})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cfg.OrgClient.OrgServerURL)
}

// checkOrgConsoleCredentialOrigin is ORG-5 (GRD-4): the CLI sends a
// credential (a stored console session or an org API token) only to the
// origin its session was signed in at (recorded, "" for a token or a
// session file an older CLI wrote) or to the org server this machine is
// enrolled with (read under the account's own home, never $HOME). Any other
// server named by --server, $OBSERVER_ORG_URL, a --config or a config.toml
// under a $HOME the line sets is refused before any request is made: the
// session is the member's sign-in, and a server of a caller's choosing would
// receive it.
func checkOrgConsoleCredentialOrigin(base, recorded, what string) error {
	origin, err := orgConsoleOrigin(base)
	if err != nil {
		return usagef("--server %s", err)
	}
	allowed := []string{}
	if recorded != "" {
		if o, err := orgConsoleOrigin(recorded); err == nil {
			allowed = append(allowed, o)
		}
	}
	if enrolled := orgConsoleEnrolledURL(); enrolled != "" {
		if o, err := orgConsoleOrigin(enrolled); err == nil {
			allowed = append(allowed, o)
		}
	}
	for _, a := range allowed {
		if a == origin {
			return nil
		}
	}
	if len(allowed) == 0 {
		return usagef("refusing to send the %s to %s: it records no org server it was signed in at and this machine is not enrolled; sign in there with `observer org-console login --server %s`", what, origin, origin)
	}
	return usagef("refusing to send the %s to %s: it goes only to %s (where it was signed in, or the org server this machine is enrolled with); sign in there with `observer org-console login --server %s`", what, origin, strings.Join(allowed, " or "), origin)
}

// resolveOrgConsoleConn resolves the server and the credential: a token
// (flag file, then $OBSERVER_ORG_TOKEN) wins over a session file. A
// credential is bound to its origin (checkOrgConsoleCredentialOrigin): one
// for another server is refused here, before any request.
func resolveOrgConsoleConn(fl *orgConsoleFlags) (orgConsoleConn, error) {
	base, err := orgConsoleBase(fl)
	if err != nil {
		return orgConsoleConn{}, err
	}
	c := orgConsoleConn{base: base}
	recorded, what := "", "org API token"
	switch {
	case fl.tokenFile != "":
		b, err := os.ReadFile(fl.tokenFile) //nolint:gosec // G304: the member names their own token file
		if err != nil {
			return c, usagef("--token-file: %v", err)
		}
		c.token = strings.TrimSpace(string(b))
	case strings.TrimSpace(os.Getenv("OBSERVER_ORG_TOKEN")) != "":
		c.token = strings.TrimSpace(os.Getenv("OBSERVER_ORG_TOKEN"))
	default:
		p := fl.sessionFile
		if p == "" {
			p = orgConsoleSessionPath()
		}
		if p == "" {
			return c, nil
		}
		if _, err := os.Stat(p); err != nil {
			if fl.sessionFile != "" {
				return c, usagef("--session-file: %v", err)
			}
			return c, nil // no credential: public routes still answer, the rest say 401
		}
		sess, err := readOrgConsoleSession(p)
		if err != nil {
			return c, usagef("%v", err)
		}
		c.cookie, recorded, what = sess.Cookie(), sess.Origin, "stored console session"
	}
	if c.token != "" || c.cookie != nil {
		if err := checkOrgConsoleCredentialOrigin(base, recorded, what); err != nil {
			return orgConsoleConn{}, err
		}
	}
	return c, nil
}

// orgConsoleCall sends one request to the org server.
var orgConsoleCall = func(ctx context.Context, c orgConsoleConn, method, path string, body []byte) (dashResponse, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, dashCallTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return dashResponse{}, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" || c.cookie != nil {
		// The credential was bound to base's origin (resolveOrgConsoleConn);
		// a path that moved the request elsewhere sends nothing.
		want, _ := orgConsoleOrigin(c.base)
		if got, err := orgConsoleOrigin(req.URL.String()); err != nil || got != want {
			return dashResponse{}, nil, &dashCallError{dashExitUsage, fmt.Errorf("refusing to send the credential for %s to %s", want, req.URL.Redacted())}
		}
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	} else if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	resp, err := orgConsoleHTTPClient().Do(req) //nolint:gosec // G704: the member's own org server
	if err != nil {
		return dashResponse{}, nil, &dashCallError{dashExitUpstream, fmt.Errorf("the org server at %s did not answer: %w", c.base, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return dashResponse{}, nil, &dashCallError{dashExitUpstream, fmt.Errorf("read the org server's answer: %w", err)}
	}
	return dashResponse{Status: resp.StatusCode, Body: b, Type: resp.Header.Get("Content-Type")}, resp.Header, nil
}

// orgConsoleHTTPClient is the client every org-console request rides. It
// follows no redirect, and its transport takes no proxy from the
// environment (Proxy nil, the AA-13 precedent): a line that set HTTPS_PROXY
// and a CA of its own (SSL_CERT_FILE / SSL_CERT_DIR) would otherwise carry
// the member's stored session or token through a proxy the agent chose
// (fork-merge review round 2, R2-2). R-116 also denies the line itself.
func orgConsoleHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// orgConsoleBody builds the JSON body (or, for a GET, the query) from --data,
// -f key=value (strings) and -F key=value (JSON values: numbers, true/false,
// null, objects, arrays; @file reads one).
func orgConsoleBody(fl *orgConsoleFlags) (map[string]any, bool, error) {
	payload := map[string]any{}
	given := false
	if strings.TrimSpace(fl.data) != "" {
		raw, err := readDashData(fl.data)
		if err != nil {
			return nil, false, usagef("--data: %v", err)
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, false, usagef("--data is not a JSON object: %v", err)
		}
		given = true
	}
	for _, kv := range fl.fields {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, false, usagef("-f wants key=value, got %q", kv)
		}
		payload[k] = v
		given = true
	}
	for _, kv := range fl.rawFields {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, false, usagef("-F wants key=value, got %q", kv)
		}
		raw := []byte(v)
		if strings.HasPrefix(v, "@") {
			b, err := os.ReadFile(strings.TrimPrefix(v, "@")) //nolint:gosec // G304: the member names their own file
			if err != nil {
				return nil, false, usagef("-F %s: %v", k, err)
			}
			raw = b
		}
		var x any
		if err := json.Unmarshal(raw, &x); err != nil {
			x = v // not JSON: the string itself, as gh api -F does
		}
		payload[k] = x
		given = true
	}
	return payload, given, nil
}

// buildOrgConsoleRequest fills the route's parameters from args and returns
// the path (with its query) and the body.
func buildOrgConsoleRequest(v orgConsoleVerb, args []string, fl *orgConsoleFlags) (string, []byte, error) {
	if len(args) != len(v.Params) {
		names := make([]string, len(v.Params))
		for i, p := range v.Params {
			names[i] = "<" + p + ">"
		}
		return "", nil, usagef("%s takes %d argument(s) %s, got %d", strings.Join(v.Words, " "), len(v.Params), strings.Join(names, " "), len(args))
	}
	path := v.Route
	ai := 0
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if !strings.HasPrefix(s, "{") {
			continue
		}
		val := strings.TrimSpace(args[ai])
		if val == "" {
			return "", nil, usagef("<%s> is empty", v.Params[ai])
		}
		if strings.HasSuffix(s, "...}") {
			parts := strings.Split(val, "/")
			for j := range parts {
				parts[j] = url.PathEscape(parts[j])
			}
			segs[i] = strings.Join(parts, "/")
		} else {
			segs[i] = url.PathEscape(val)
		}
		ai++
	}
	path = strings.Join(segs, "/")
	payload, given, err := orgConsoleBody(fl)
	if err != nil {
		return "", nil, err
	}
	q := url.Values{}
	for _, kv := range fl.query {
		k, val, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return "", nil, usagef("--query wants key=value, got %q", kv)
		}
		q.Add(k, val)
	}
	var body []byte
	if v.Method == http.MethodGet {
		keys := make([]string, 0, len(payload))
		for k := range payload {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			q.Set(k, fmt.Sprint(payload[k]))
		}
	} else if given {
		body, _ = json.Marshal(payload) //nolint:errchkjson // decoded JSON and strings always encode
	}
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path, body, nil
}

// orgConsoleRun resolves the connection, sends, prints and maps the exit code.
func orgConsoleRun(cmd *cobra.Command, fl *orgConsoleFlags, method, path string, body []byte) error {
	c, err := resolveOrgConsoleConn(fl)
	if err != nil {
		return orgConsoleUsage(cmd, err)
	}
	resp, _, err := orgConsoleCall(cmd.Context(), c, method, path, body)
	if err != nil {
		return dashCallFailed(cmd, err)
	}
	if resp.Status == http.StatusUnauthorized && c.token != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "observer: the token was refused here: whole-admin and step-up-covered routes take a console session (`observer org-console login`), as in the browser")
	}
	return dashPrintFrom(cmd, resp, fl.outPath, "the org server")
}

// orgConsoleUsage prints a usage error (exit 2) or a plain failure (exit 1).
func orgConsoleUsage(cmd *cobra.Command, err error) error {
	var u dashUsage
	if errors.As(err, &u) {
		return dashUsageError(cmd, "%s", u.msg)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
	return exitErr(dashExitFailed)
}

// newOrgConsoleVerbCmd builds one route's verb.
func newOrgConsoleVerbCmd(v orgConsoleVerb) *cobra.Command {
	use := v.Words[len(v.Words)-1]
	for _, p := range v.Params {
		use += " <" + p + ">"
	}
	fl := &orgConsoleFlags{}
	cmd := &cobra.Command{
		Use:   use,
		Short: v.Method + " " + v.Route,
		Long: "Calls " + v.Method + " " + v.Route + " on the organization server, the route the web console\n" +
			"calls, as you (API token or console session), and prints its JSON answer.\n" +
			"Body fields: -f key=value, -F key=<json>, --data <json|@file|->; -q adds query parameters.\n" +
			dashExitCodesHelp,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if v.Destructive() && !fl.yes {
				return dashUsageError(cmd, "%s changes the organization; pass --yes to confirm (the console asks too)", strings.Join(v.Words, " "))
			}
			path, body, err := buildOrgConsoleRequest(v, args, fl)
			if err != nil {
				return orgConsoleUsage(cmd, err)
			}
			return orgConsoleRun(cmd, fl, v.Method, path, body)
		},
	}
	addOrgConsoleConnFlags(cmd, fl)
	f := cmd.Flags()
	f.StringArrayVarP(&fl.query, "query", "q", nil, "extra query parameter key=value (repeatable)")
	f.StringArrayVarP(&fl.fields, "field", "f", nil, "string field key=value (repeatable; a GET sends it as a query parameter)")
	f.StringArrayVarP(&fl.rawFields, "raw-field", "F", nil, "JSON field key=<json> or key=@file (repeatable)")
	if v.Method != http.MethodGet {
		f.StringVar(&fl.data, "data", "", "JSON body: an object, @file, or - for stdin (-f/-F win)")
	}
	f.StringVarP(&fl.outPath, "output", "o", "", "write a 2xx answer to this file (an export or download) instead of stdout")
	if v.Destructive() {
		f.BoolVar(&fl.yes, "yes", false, "confirm the change")
	}
	return cmd
}

// newOrgConsoleCmd is `observer org-console`.
func newOrgConsoleCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "org-console",
		Short: "The organization server's web console from the CLI: every console page and action, as you",
		Long: "Every page and action of the organization server's web console as a verb, calling the\n" +
			"same route with your own permission. Sign in with `org-console login` (a console\n" +
			"session, as the browser) or use an org API token ($OBSERVER_ORG_TOKEN or\n" +
			"--token-file; scoped; whole-admin and step-up-covered routes stay session-only).\n\n" +
			"  observer org-console login --email you@example.com --password-stdin\n" +
			"  observer org-console members get\n" +
			"  observer org-console members deactivate <id> --yes\n" +
			"  observer org-console routes            # every route and its verb\n\n" +
			dashExitCodesHelp,
		Args: unknownSubcommandArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.AddCommand(newOrgConsoleLoginCmd(), newOrgConsoleLogoutCmd(), newOrgConsoleRoutesCmd(), newOrgConsoleCallCmd())
	installOrgConsoleVerbs(root)
	return root
}

// installOrgConsoleVerbs adds every route's verb under root, creating the
// groups. A verb whose name already exists panics (TestOrgConsoleWebCLIParity
// builds the tree, so it can never ship).
func installOrgConsoleVerbs(root *cobra.Command) {
	// Every verb whose route is not a GET changes the organization with the
	// member's stored credential: the guard reads those as the person's (R-165;
	// policy.RegisterRemoteVerbs), registered from this very table with each
	// built verb's own flags, so the guard reads its help the way pflag does.
	verbs := make([]policy.RemoteVerb, 0, len(orgConsoleVerbs()))
	for _, v := range orgConsoleVerbs() {
		parent := root
		for _, w := range v.Words[:len(v.Words)-1] {
			next := dashChild(parent, w)
			if next == nil {
				next = &cobra.Command{Use: w, Short: "Org console: " + w, Args: unknownSubcommandArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
				parent.AddCommand(next)
			}
			parent = next
		}
		if dashChild(parent, v.Words[len(v.Words)-1]) != nil {
			panic("orgconsole: verb already exists: " + strings.Join(v.Words, " "))
		}
		cmd := newOrgConsoleVerbCmd(v)
		parent.AddCommand(cmd)
		value, boolean := remoteVerbFlags(cmd)
		verbs = append(verbs, policy.RemoteVerb{
			Path: append([]string{"org-console"}, v.Words...), Write: v.Method != http.MethodGet,
			ValueFlags: value, BoolFlags: boolean,
		})
	}
	policy.RegisterRemoteVerbs("org-console", verbs)
}

// remoteVerbFlags lists a built verb's own flags the way the guard reads
// them (policy.RemoteVerb): every spelling of a flag that takes a value, and
// of one that takes none (pflag's NoOptDefVal), help left out (the guard
// knows -h and --help).
func remoteVerbFlags(cmd *cobra.Command) (value, boolean []string) {
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name == "help" {
			return
		}
		names := []string{"--" + f.Name}
		if f.Shorthand != "" {
			names = append(names, "-"+f.Shorthand)
		}
		if f.NoOptDefVal != "" {
			boolean = append(boolean, names...)
		} else {
			value = append(value, names...)
		}
	})
	return value, boolean
}

// newOrgConsoleLoginCmd is `org-console login`: a console session for this
// CLI. On the local rail it signs in with email and password (POST
// /api/org/local-login, the sign-in page's own call); for an SSO rail it
// takes the session cookie of a browser sign-in (--cookie, from the
// browser's cookie store), since OIDC/SAML sign-in is a browser redirect,
// and stores the CLI's own session the org server swaps it for
// (orgConsoleCookieLogin), or --device has the browser approve one.
func newOrgConsoleLoginCmd() *cobra.Command {
	fl := &orgConsoleFlags{}
	var email, cookie, client string
	var passwordStdin, device bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to the org console (local rail: email + password; SSO: --device, approved in the browser, or --cookie)",
		Long: "Signs this CLI in to the org console with a console session of yours.\n\n" +
			"  --device               any rail (SSO included): prints the console's approval page\n" +
			"                         and a code; approve it there where you are signed in. The\n" +
			"                         session is yours (your role), never counts as a recent\n" +
			"                         sign-in for step-up, and lasts at most a browser session.\n" +
			"  --email --password-stdin  the local rail.\n" +
			"  --cookie name=value    a browser session cookie: the org server swaps it for\n" +
			"                         a session of the CLI's own (the browser stays signed\n" +
			"                         in), which cannot approve a CLI sign-in.\n\n" + dashExitCodesHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := fl.sessionFile
			if out == "" {
				out = orgConsoleSessionPath()
			}
			if out == "" {
				return dashUsageError(cmd, "no home directory for the session file; pass --session-file")
			}
			if device {
				if cookie != "" || email != "" || passwordStdin {
					return dashUsageError(cmd, "--device takes no --cookie, --email or --password-stdin")
				}
				fl.tokenFile, fl.sessionFile = "", os.DevNull // sign in with no credential
				base, err := orgConsoleBase(fl)
				if err != nil {
					return orgConsoleUsage(cmd, err)
				}
				return orgConsoleDeviceLogin(cmd, base, out, client)
			}
			if cookie != "" {
				name, value, ok := strings.Cut(strings.TrimSpace(cookie), "=")
				if !ok || !strings.HasSuffix(name, "sbo_org_session") || value == "" {
					return dashUsageError(cmd, "--cookie wants the console's session cookie as name=value (sbo_org_session=... or __Host-sbo_org_session=...)")
				}
				// The cookie is the console's at the server this login
				// names: the session file records that origin (ORG-5).
				fl.tokenFile, fl.sessionFile = "", os.DevNull
				base, err := orgConsoleBase(fl)
				if err != nil {
					return orgConsoleUsage(cmd, err)
				}
				return orgConsoleCookieLogin(cmd, base, out, name, value)
			}
			if email == "" || !passwordStdin {
				return dashUsageError(cmd, "login needs --email and --password-stdin (local rail), or --cookie (SSO rail)")
			}
			pw, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return dashUsageError(cmd, "read the password from stdin: %v", err)
			}
			pw = strings.TrimRight(pw, "\r\n")
			if pw == "" {
				return dashUsageError(cmd, "empty password on stdin")
			}
			fl.tokenFile, fl.sessionFile = "", os.DevNull // sign in with no credential
			base, err := orgConsoleBase(fl)
			if err != nil {
				return orgConsoleUsage(cmd, err)
			}
			// "client": "cli" marks the session as the CLI's, so the org
			// server never lets it approve a device sign-in (an older
			// server ignores it).
			body, _ := json.Marshal(map[string]string{"email": email, "password": pw, "client": "cli"}) //nolint:errchkjson // three strings
			resp, hdr, err := orgConsoleCall(cmd.Context(), orgConsoleConn{base: base}, http.MethodPost, "/api/org/local-login", body)
			if err != nil {
				return dashCallFailed(cmd, err)
			}
			if resp.Status < 200 || resp.Status >= 300 {
				return dashPrintFrom(cmd, resp, "", "the org server")
			}
			for _, sc := range (&http.Response{Header: hdr}).Cookies() {
				if strings.HasSuffix(sc.Name, "sbo_org_session") && sc.Value != "" {
					if err := writeOrgConsoleSession(cmd, out, sc.Name, sc.Value, base, orgConsoleViaPassword); err != nil {
						return err
					}
					return dashPrintFrom(cmd, resp, "", "the org server")
				}
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "observer: signed in but the server set no session cookie")
			return exitErr(dashExitFailed)
		},
	}
	addOrgConsoleConnFlags(cmd, fl)
	cmd.Flags().StringVar(&email, "email", "", "your email (local rail)")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin (local rail)")
	cmd.Flags().StringVar(&cookie, "cookie", "", "store a browser session cookie name=value (SSO rail)")
	cmd.Flags().BoolVar(&device, "device", false, "sign in by approving a code in the console in your browser (any rail, SSO included)")
	cmd.Flags().StringVar(&client, "client", "", "what the approval page calls this CLI with --device (default: observer org-console on <hostname>)")
	return cmd
}

// orgConsoleDeviceSleep is the --device poll wait (tests replace it).
var orgConsoleDeviceSleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// orgConsoleDeviceLogin is `org-console login --device` (L3): the org
// server's device login (internal/orgserver/orgdevice). It starts
// a sign-in, prints the console page and code, polls until the member
// approves or refuses it in the browser, and stores the console session the
// server hands over once, like `login` does.
func orgConsoleDeviceLogin(cmd *cobra.Command, base, out, client string) error {
	if client == "" {
		host, _ := os.Hostname()
		client = "observer org-console on " + host
	}
	ctx := cmd.Context()
	conn := orgConsoleConn{base: base}
	post := func(path string, v any) (dashResponse, map[string]any, error) {
		b, _ := json.Marshal(v) //nolint:errchkjson // strings
		resp, _, err := orgConsoleCall(ctx, conn, http.MethodPost, path, b)
		m := map[string]any{}
		if err == nil {
			_ = json.Unmarshal(resp.Body, &m)
		}
		return resp, m, err
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	resp, code, err := post("/api/org/device/code", map[string]string{"client_id": client})
	if err != nil {
		return dashCallFailed(cmd, err)
	}
	if resp.Status != http.StatusOK {
		if resp.Status == http.StatusNotFound {
			fmt.Fprintln(cmd.ErrOrStderr(), "observer: this org server has no device login (an older server); use --cookie")
		}
		return dashPrintFrom(cmd, resp, "", "the org server")
	}
	device, user := str(code, "device_code"), str(code, "user_code")
	page := str(code, "verification_uri_complete")
	if page == "" {
		page = base + "/me/device?code=" + user
	}
	interval, expires := 5*time.Second, 10*time.Minute
	if n, ok := code["interval"].(float64); ok && n >= 1 {
		interval = time.Duration(n) * time.Second
	}
	if n, ok := code["expires_in"].(float64); ok && n >= 1 {
		expires = time.Duration(n) * time.Second
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Open %s\nwhere you are signed in to the org console, check that the code is %s and the address\nshown is this machine's, and approve. Waiting (%s)...\n", page, user, expires.Round(time.Minute))
	deadline := time.Now().Add(expires)
	for {
		if err := orgConsoleDeviceSleep(ctx, interval); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
			return exitErr(dashExitFailed)
		}
		resp, tok, err := post("/api/org/device/token", map[string]string{
			"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": device,
		})
		if err != nil {
			return dashCallFailed(cmd, err)
		}
		if resp.Status == http.StatusOK {
			name, value := str(tok, "cookie_name"), str(tok, "session")
			if !strings.HasSuffix(name, "sbo_org_session") || value == "" {
				fmt.Fprintln(cmd.ErrOrStderr(), "observer: the org server's answer has no console session")
				return exitErr(dashExitFailed)
			}
			if err := writeOrgConsoleSession(cmd, out, name, value, base, orgConsoleViaDevice); err != nil {
				return err
			}
			b, _ := json.Marshal(map[string]string{ //nolint:errchkjson // strings
				"user_id": str(tok, "user_id"), "method": str(tok, "method"), "expires_at": str(tok, "expires_at"), "session_file": out,
			})
			fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return nil
		}
		switch e := str(tok, "error"); e {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied", "expired_token", "invalid_grant":
			fmt.Fprintf(cmd.ErrOrStderr(), "observer: %s: %s\n", e, str(tok, "error_description"))
			return exitErr(dashExitRefused)
		default:
			return dashPrintFrom(cmd, resp, "", "the org server")
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(cmd.ErrOrStderr(), "observer: not approved in time; run it again")
			return exitErr(dashExitRefused)
		}
	}
}

// writeOrgConsoleSession stores the session: the cookie in the keystore,
// the rest in path with the origin of base, the org server it was signed in
// at (ORG-5: the CLI sends the session only there or to the enrolled org
// server), and how it was obtained (orgconsole_sessionstore.go).
func writeOrgConsoleSession(cmd *cobra.Command, path, name, value, base, via string) error {
	origin, err := orgConsoleOrigin(base)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
		return exitErr(dashExitFailed)
	}
	if err := writeOrgConsoleSessionStore(path, orgConsoleSession{CookieName: name, Value: value, Origin: origin, Via: via}); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
		return exitErr(dashExitFailed)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "console session stored (the cookie in the %s keystore, the rest in %s)\n", openOrgConsoleKeystore(path).Backend(), path)
	return nil
}

// newOrgConsoleLogoutCmd is `org-console logout`: end this CLI's console
// session at the org server, then forget it here (ORG-S2: before v1.49.2 it
// only deleted the file and the session lived on at the server until it
// expired). If the server cannot be reached the session is kept, so logout
// can be run again; --local-only forgets it here anyway.
func newOrgConsoleLogoutCmd() *cobra.Command {
	fl := &orgConsoleFlags{}
	var localOnly bool
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Sign this CLI's console session out at the organization server and forget it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := fl.sessionFile
			if p == "" {
				p = orgConsoleSessionPath()
			}
			if p == "" {
				return dashUsageError(cmd, "no home directory for the session file; pass --session-file")
			}
			sess, err := readOrgConsoleSession(p)
			switch {
			case errors.Is(err, os.ErrNotExist):
				fmt.Fprintln(cmd.ErrOrStderr(), "no console session stored")
				return nil
			case err != nil:
				// Unreadable (not one the CLI wrote, or its secret is gone):
				// nothing to send, so forget what is here.
				if rerr := removeOrgConsoleSession(p, orgConsoleSessionRecordOf(p)); rerr != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", rerr)
					return exitErr(dashExitFailed)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\nconsole session forgotten here; it could not be signed out at the server\n", err)
				return nil
			}
			if !localOnly {
				if code := orgConsoleRevokeOwnSession(cmd, fl, sess); code != 0 {
					return exitErr(code)
				}
			}
			if err := removeOrgConsoleSession(p, sess); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
				return exitErr(dashExitFailed)
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "console session forgotten (sign out everywhere: `observer org-console me sessions revoke-others --yes`)")
			return nil
		},
	}
	cmd.Flags().StringVar(&fl.sessionFile, "session-file", "", "session file (default ~/.observer/org-console-session)")
	cmd.Flags().StringVar(&fl.server, "server", "", "org server base URL (default: where the session was signed in)")
	cmd.Flags().StringVar(&fl.configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&localOnly, "local-only", false, "forget the session here without signing it out at the server (it then lasts until it expires)")
	return cmd
}

// orgConsoleSessionRecordOf is the keystore record a session file at p
// would use, for forgetting an unreadable one.
func orgConsoleSessionRecordOf(p string) orgConsoleSession {
	return orgConsoleSession{Record: orgConsoleSessionRecord(p)}
}

// orgConsoleRevokeOwnSession signs sess out at the org server it was
// signed in at: it finds the session marked current in My profile >
// Sessions (GET /api/org/me/sessions) and ends it (DELETE
// /api/org/me/sessions/{id}). It returns 0 when the session is ended or was
// already over (401), or the exit code to stop with: the session is then
// kept, so logout can run again.
func orgConsoleRevokeOwnSession(cmd *cobra.Command, fl *orgConsoleFlags, sess orgConsoleSession) int {
	base := fl.server
	if base == "" {
		base = sess.Origin
	}
	if base == "" {
		base = orgConsoleEnrolledURL()
	}
	if base == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "observer: the session records no org server and this machine is not enrolled; pass --server, or --local-only to forget it here")
		return dashExitUsage
	}
	probe := &orgConsoleFlags{server: base, configPath: fl.configPath}
	b, err := orgConsoleBase(probe)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
		return dashExitUsage
	}
	if err := checkOrgConsoleCredentialOrigin(b, sess.Origin, "stored console session"); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
		return dashExitUsage
	}
	conn := orgConsoleConn{base: b, cookie: sess.Cookie()}
	ctx := cmd.Context()
	keep := func(why string) int {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %s; the session is kept: run logout again, or pass --local-only to forget it here (it then lasts at the server until it expires)\n", why)
		return dashExitUpstream
	}
	resp, _, err := orgConsoleCall(ctx, conn, http.MethodGet, "/api/org/me/sessions", nil)
	if err != nil {
		return keep(err.Error())
	}
	if resp.Status == http.StatusUnauthorized {
		fmt.Fprintln(cmd.ErrOrStderr(), "the session had already ended at the server")
		return 0
	}
	if resp.Status != http.StatusOK {
		return keep(fmt.Sprintf("the org server answered %d to the session list", resp.Status))
	}
	var list struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	if json.Unmarshal(resp.Body, &list) != nil {
		return keep("the org server's session list is not readable")
	}
	id := ""
	for _, row := range list.Sessions {
		if row.Current {
			id = row.ID
		}
	}
	if id == "" {
		// A session from before the server kept a list: only "sign out
		// everywhere" ends it.
		fmt.Fprintln(cmd.ErrOrStderr(), "the org server does not list this session, so it cannot be signed out on its own; it lasts until it expires (sign out everywhere: `observer org-console me sessions revoke-others --yes`)")
		return 0
	}
	resp, _, err = orgConsoleCall(ctx, conn, http.MethodDelete, "/api/org/me/sessions/"+url.PathEscape(id), nil)
	if err != nil {
		return keep(err.Error())
	}
	switch resp.Status {
	case http.StatusOK, http.StatusNotFound, http.StatusUnauthorized:
	default:
		return keep(fmt.Sprintf("the org server answered %d to the sign-out", resp.Status))
	}
	msg := "signed out at the org server"
	if sess.Via == orgConsoleViaCookie {
		msg += " (it was the browser session you copied the cookie from, so that browser is signed out too)"
	}
	fmt.Fprintln(cmd.ErrOrStderr(), msg)
	return 0
}

// newOrgConsoleRoutesCmd is `org-console routes`: the parity table.
func newOrgConsoleRoutesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "routes",
		Short: "List every org console route and its verb",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type row struct {
				Route       string `json:"route"`
				Verb        string `json:"verb"`
				Destructive bool   `json:"destructive,omitempty"`
			}
			var rows []row
			for _, v := range orgConsoleVerbs() {
				verb := "observer org-console " + strings.Join(v.Words, " ")
				for _, p := range v.Params {
					verb += " <" + p + ">"
				}
				rows = append(rows, row{Route: v.Method + " " + v.Route, Verb: verb, Destructive: v.Destructive()})
			}
			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(rows)
			}
			for _, r := range rows {
				fmt.Fprintf(w, "%-70s %s\n", r.Route, r.Verb)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the table as JSON")
	return cmd
}

// newOrgConsoleCallCmd is `org-console call METHOD PATH`: any org route, for
// a route newer than this CLI's table.
func newOrgConsoleCallCmd() *cobra.Command {
	fl := &orgConsoleFlags{}
	cmd := &cobra.Command{
		Use:   "call <method> <path>",
		Short: "Call any organization server route as you (for a route newer than this CLI)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 2 {
				return dashUsageError(cmd, "call takes <method> <path>")
			}
			method := strings.ToUpper(args[0])
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				return dashUsageError(cmd, "method %q is not GET, POST, PUT, PATCH or DELETE", args[0])
			}
			if !strings.HasPrefix(args[1], "/") {
				return dashUsageError(cmd, "path %q must start with /", args[1])
			}
			if method != http.MethodGet && !fl.yes {
				return dashUsageError(cmd, "call %s changes the organization; pass --yes to confirm", method)
			}
			v := orgConsoleVerb{Method: method, Route: args[1], Words: []string{"call"}}
			path, body, err := buildOrgConsoleRequest(v, nil, fl)
			if err != nil {
				return orgConsoleUsage(cmd, err)
			}
			return orgConsoleRun(cmd, fl, method, path, body)
		},
	}
	addOrgConsoleConnFlags(cmd, fl)
	f := cmd.Flags()
	f.StringArrayVarP(&fl.query, "query", "q", nil, "query parameter key=value (repeatable)")
	f.StringArrayVarP(&fl.fields, "field", "f", nil, "string field key=value (repeatable)")
	f.StringArrayVarP(&fl.rawFields, "raw-field", "F", nil, "JSON field key=<json> (repeatable)")
	f.StringVar(&fl.data, "data", "", "JSON body: an object, @file, or - for stdin")
	f.StringVarP(&fl.outPath, "output", "o", "", "write a 2xx answer to this file")
	f.BoolVar(&fl.yes, "yes", false, "confirm a non-GET call")
	return cmd
}
