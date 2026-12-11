package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// dashverbs.go is the CLI half of web/CLI parity for the local dashboard
// (T10, 2026-12-06): every page and action the dashboard serves to the web UI
// has a CLI verb with the same permission, JSON output and scripting-safe
// exit codes. A verb here never reimplements a page: it calls the very route
// the page calls, on the daemon that serves THIS database (resolveDaemonHandoff,
// the one hand-off seam), so the data source, the guards (component gate,
// org-hidden sections, the box-caller refusal, the launch hold) and the
// permission are the route's own by construction. webparity.go maps every
// registered route to its verb; webparity_test.go fails when one has none.
//
// Exit codes (every verb here, `observer api`, `observer org-console` and the
// `observer cloud` account verbs; the scheme shctl uses, plus 6):
//
//	0  the daemon answered 2xx; its JSON body is on stdout
//	1  error: a local failure, or an answer outside the classes below (a 400
//	   or 422 bad request: the body on stdout, the status on stderr)
//	2  usage: a missing argument, a bad flag value, a mutation without --yes
//	3  not found: HTTP 404 (or 410)
//	4  refused: HTTP 401, 403, 409, 423 or 429 (signed out, forbidden, a
//	   policy refusal such as a component gate, the box-caller refusal or a
//	   conflict), or the daemon now serves another database
//	5  upstream failure: HTTP 5xx, or the daemon/server did not answer
//	   (connection refused, timeout, no daemon serves this database)
//	6  held: the daemon attributed the request to an agent and holds the launch
//	   for a human's confirm (HTTP 202, code confirm_required); nothing ran yet.
//	   The same code `observer launch` uses for a held launch.

// Exit codes of the daemon-backed verbs.
const (
	dashExitOK       = 0
	dashExitFailed   = 1
	dashExitUsage    = 2
	dashExitNotFound = 3
	dashExitRefused  = 4
	dashExitUpstream = 5
	// dashExitHeld is launchExitPending's value (launch_cli.go, which a build
	// without terminals leaves out): a launch route answered 202
	// confirm_required, so no agent has started.
	dashExitHeld = 6
)

// dashExitCodesHelp is the exit-code paragraph of every verb's help.
const dashExitCodesHelp = "Exit codes: 0 ok, 1 error, 2 usage, 3 not found (HTTP 404), 4 refused\n" +
	"(HTTP 401/403/409, a policy refusal), 5 upstream failure (5xx, the daemon or\n" +
	"server did not answer), 6 held for a human's confirm (a launch an agent asked\n" +
	"for; nothing started). The HTTP status is on stderr, the answer on stdout."

// dashExitForStatus maps a non-2xx HTTP status onto the exit code.
func dashExitForStatus(status int) int {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return dashExitNotFound
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusConflict ||
		status == http.StatusLocked || status == http.StatusTooManyRequests:
		return dashExitRefused
	case status >= 500:
		return dashExitUpstream
	case status >= 200 && status < 300:
		return dashExitOK
	}
	return dashExitFailed
}

// dashCallError is a failed call that carries its exit code (dashCall's
// errors: no daemon or no answer is upstream, a database mismatch refused).
type dashCallError struct {
	code int
	err  error
}

func (e *dashCallError) Error() string { return e.err.Error() }
func (e *dashCallError) Unwrap() error { return e.err }

// dashErrExit is the exit code of a call that got no HTTP answer: the code a
// dashCallError carries, 5 for a transport failure (refused, reset, timeout,
// unreachable), else 1.
func dashErrExit(err error) int {
	var ce *dashCallError
	if errors.As(err, &ce) {
		return ce.code
	}
	var ue *url.Error
	var ne net.Error
	if errors.As(err, &ue) || errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrUnexpectedEOF) {
		return dashExitUpstream
	}
	return dashExitFailed
}

// dashCallFailed prints a call that got no answer and returns its exit code.
func dashCallFailed(cmd *cobra.Command, err error) error {
	fmt.Fprintf(cmd.ErrOrStderr(), "observer: %v\n", err)
	return exitErr(dashErrExit(err))
}

// dashCallTimeout bounds one daemon request (a scan or a sync started from a
// verb answers with a job id, never by running to completion inline).
const dashCallTimeout = 2 * time.Minute

// dashUsageError prints msg and returns the usage exit code.
func dashUsageError(cmd *cobra.Command, format string, a ...any) error {
	fmt.Fprintf(cmd.ErrOrStderr(), "observer: "+format+"\n", a...)
	return exitErr(dashExitUsage)
}

// dashResponse is one daemon answer.
type dashResponse struct {
	Status int
	Body   []byte
	Type   string
}

// dashCall sends one request to the dashboard route path (with its query) on
// the daemon that serves this CLI's database. A non-GET request carries the
// double-submit confirm pair (header + cookie, the pair the dashboard's own
// page sends after a load) and application/json: those prove the request is
// not a cross-site browser form, which a loopback CLI run by the owner is
// not; every other check (Local/View capability, component, org-hidden
// section, box caller, launch hold) is the route's own and still applies.
var dashCall = func(ctx context.Context, configPath, method, path string, body []byte) (dashResponse, error) {
	t := resolveDaemonHandoff(ctx, configPath)
	if !t.Use {
		reason := t.Reason
		if reason == "" {
			reason = "nothing listens at " + strings.TrimPrefix(t.Base, "http://")
		}
		return dashResponse{}, &dashCallError{dashExitUpstream, fmt.Errorf("no running Observer daemon serves this database (%s); start it with `observer start`", reason)}
	}
	ctx, cancel := context.WithTimeout(ctx, dashCallTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.Base+path, rd)
	if err != nil {
		return dashResponse{}, err
	}
	t.setDBIdentity(req)
	req.Header.Set("Accept", "application/json")
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
		token := dashConfirmToken()
		req.Header.Set(pushNowConfirmHeader, token)
		//nolint:gosec // G124: the request half of the double-submit pair, not a cookie this process sets
		req.AddCookie(&http.Cookie{Name: pushNowConfirmCookie, Value: token})
	}
	resp, err := (&http.Client{}).Do(req) //nolint:gosec // G704: this node's own dashboard, resolved by resolveDaemonHandoff
	if err != nil {
		if isConnRefused(err) {
			return dashResponse{}, &dashCallError{dashExitUpstream, errors.New("the Observer daemon stopped answering; start it with `observer start`")}
		}
		return dashResponse{}, &dashCallError{dashExitUpstream, fmt.Errorf("the daemon at %s did not answer: %w", t.Base, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if isDBIdentityRefusal(resp, t.DBIdentity) {
		return dashResponse{}, &dashCallError{dashExitRefused, errors.New("the daemon at that address now serves another database; nothing was sent")}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return dashResponse{}, &dashCallError{dashExitUpstream, fmt.Errorf("read the daemon's answer: %w", err)}
	}
	return dashResponse{Status: resp.StatusCode, Body: b, Type: resp.Header.Get("Content-Type")}, nil
}

// dashConfirmToken is a fresh 32-byte hex double-submit token.
func dashConfirmToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// dashPrint writes the daemon's answer: JSON indented on stdout, other bodies
// verbatim (to --output when given, for a download such as the xlsx export),
// and maps the status onto the exit code.
func dashPrint(cmd *cobra.Command, resp dashResponse, outPath string) error {
	return dashPrintFrom(cmd, resp, outPath, "the daemon")
}

// dashPrintFrom is dashPrint naming who answered ("the daemon", "the org
// server") in the failure line.
func dashPrintFrom(cmd *cobra.Command, resp dashResponse, outPath, who string) error {
	out := cmd.OutOrStdout()
	// A launch held for a human is not a download and not a success: its JSON
	// answer (the hold's id) goes to stdout even under --output, the confirm
	// command to stderr, and the exit code is the held one, so a script or an
	// agent never reads "2xx" as "the agent started".
	held := dashHeldForConfirm(resp)
	if outPath != "" && resp.Status >= 200 && resp.Status < 300 && !held {
		if err := os.WriteFile(outPath, resp.Body, 0o600); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "observer: write %s: %v\n", outPath, err)
			return exitErr(dashExitFailed)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d bytes to %s\n", len(resp.Body), outPath)
	} else {
		var v any
		if len(bytes.TrimSpace(resp.Body)) > 0 && json.Unmarshal(resp.Body, &v) == nil {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			_ = enc.Encode(v)
		} else if len(resp.Body) > 0 {
			// A non-JSON answer (an http.Error line, a CSV): stdout keeps it
			// byte for byte so a script can still read it.
			_, _ = out.Write(resp.Body)
			if !bytes.HasSuffix(resp.Body, []byte("\n")) {
				fmt.Fprintln(out)
			}
		}
	}
	if held {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %s holds this for a human's confirm and nothing has started: run `observer terminals confirm <id>` (the id is in the answer above) in your own terminal, or confirm it on the dashboard's Terminals page\n", who)
		return exitErr(dashExitHeld)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		fmt.Fprintf(cmd.ErrOrStderr(), "observer: %s answered HTTP %d\n", who, resp.Status)
		return exitErr(dashExitForStatus(resp.Status))
	}
	return nil
}

// dashHeldForConfirm reports whether the answer is a launch route's hold for a
// human (holdForHuman in the dashboard: HTTP 202 and code confirm_required),
// the one 2xx that means nothing ran.
func dashHeldForConfirm(resp dashResponse) bool {
	if resp.Status != http.StatusAccepted {
		return false
	}
	var b struct {
		Code string `json:"code"`
	}
	return json.Unmarshal(resp.Body, &b) == nil && b.Code == dashapi.PendingCodeConfirmRequired
}

// dashField is one flag of a daemon verb: a query parameter on a GET, a JSON
// body field otherwise.
type dashField struct {
	Flag  string
	JSON  string
	Kind  string // "string" (default), "int", "bool", "strings"
	Usage string
}

// dashVerb declares one CLI verb backed by one dashboard route.
type dashVerb struct {
	// Path is the cobra path under the root, e.g. "remote sessions revoke".
	// Intermediate groups are created when missing.
	Path  string
	Short string
	// Method and Route: the dashboard route the page calls. "{name}" segments
	// are filled from positional Args of the same name, path-escaped.
	Method string
	Route  string
	// Args names the positional arguments. A name with a matching "{name}"
	// in Route fills the path; any other is a JSON body (or query) field. A
	// trailing "name..." takes the rest of the arguments as a list.
	Args []string
	// Fields are the verb's flags.
	Fields []dashField
	// Destructive verbs refuse without --yes (exit 2), as the page asks
	// before acting.
	Destructive bool
	// Download: the answer is a file (--output writes it).
	Download bool
	// NeedsBody: a save that replaces a whole section or document refuses
	// (exit 2) when neither --data nor a field flag gave it a body, so an
	// empty {} never resets the section (T10b).
	NeedsBody bool
}

// dashVerbs is every daemon-backed verb (the named verbs webparity.go points
// web routes at). Each row names exactly the route its page calls.
var dashVerbs = []dashVerb{
	// Activity (Sessions > activity feed).
	{
		Path: "actions list", Short: "List recent tool actions (the activity feed)", Method: http.MethodGet, Route: "/api/actions",
		Fields: []dashField{{Flag: "session", JSON: "session"}, {Flag: "project", JSON: "project"}, {Flag: "tool", JSON: "tool"}, {Flag: "limit", JSON: "limit", Kind: "int"}},
	},
	{Path: "actions show", Short: "Show one action in full", Method: http.MethodGet, Route: "/api/action/{id}", Args: []string{"id"}},
	{
		Path: "actions day-counts", Short: "Actions per day (the activity calendar)", Method: http.MethodGet, Route: "/api/actions/day-counts",
		Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int"}},
	},
	// Analysis page.
	{Path: "analysis headline", Short: "Spend headline (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/headline", Fields: dashWindowFields},
	{Path: "analysis trend", Short: "Spend trend (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/trend", Fields: dashWindowFields},
	{Path: "analysis movers", Short: "Biggest spend movers (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/movers", Fields: dashWindowFields},
	{Path: "analysis top-sessions", Short: "Most expensive sessions (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/top-sessions", Fields: dashWindowFields},
	{Path: "analysis cost-by-hour", Short: "Spend by hour of day (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/cost-by-hour", Fields: dashWindowFields},
	{Path: "analysis cost-by-dow-hour", Short: "Spend by weekday and hour (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/cost-by-dow-hour", Fields: dashWindowFields},
	{Path: "analysis cache-savings-trend", Short: "Cache savings trend (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/cache-savings-trend", Fields: dashWindowFields},
	{Path: "analysis routing-suggestions", Short: "Routing suggestions (Analysis page)", Method: http.MethodGet, Route: "/api/analysis/routing-suggestions", Fields: dashWindowFields},
	// Announcements banner.
	{Path: "announcements", Short: "Show the dashboard's announcements", Method: http.MethodGet, Route: "/api/announcements"},
	// Arena.
	{Path: "arena models", Short: "Models available to the arena", Method: http.MethodGet, Route: "/api/arena/models"},
	{Path: "arena runs", Short: "List arena runs", Method: http.MethodGet, Route: "/api/arena/runs"},
	{Path: "arena show", Short: "Show one arena run", Method: http.MethodGet, Route: "/api/arena/runs/{id}", Args: []string{"id"}},
	// Budget (Cost page budget card).
	{Path: "budget show", Short: "Show the spend budget and its use (Cost page)", Method: http.MethodGet, Route: "/api/budget"},
	{Path: "budget status", Short: "Budget status snapshot (the header warning)", Method: http.MethodGet, Route: "/api/budget/status"},
	// Cache page.
	{Path: "cache overview", Short: "Prompt-cache overview (Cache page)", Method: http.MethodGet, Route: "/api/cache/overview", Fields: dashWindowFields},
	{Path: "cache events", Short: "Prompt-cache events (Cache page)", Method: http.MethodGet, Route: "/api/cache/events", Fields: dashWindowFields},
	{Path: "cache entry-states", Short: "Prompt-cache entry states (Cache page)", Method: http.MethodGet, Route: "/api/cache/entry-states"},
	{Path: "cache timeseries", Short: "Prompt-cache time series (Cache page)", Method: http.MethodGet, Route: "/api/cache/timeseries", Fields: dashWindowFields},
	// Compression page.
	{Path: "compression by-model", Short: "Compression savings by model", Method: http.MethodGet, Route: "/api/compression/by-model", Fields: dashWindowFields},
	{Path: "compression events", Short: "Compression events", Method: http.MethodGet, Route: "/api/compression/events", Fields: dashWindowFields},
	{Path: "compression retrieval", Short: "Compressed-content retrievals", Method: http.MethodGet, Route: "/api/compression/retrieval", Fields: dashWindowFields},
	{Path: "compression rolling-cost", Short: "Rolling cost with and without compression", Method: http.MethodGet, Route: "/api/compression/rolling-cost", Fields: dashWindowFields},
	{Path: "compression timeseries", Short: "Compression time series", Method: http.MethodGet, Route: "/api/compression/timeseries", Fields: dashWindowFields},
	// Settings.
	{Path: "config reload", Short: "Ask the daemon to re-read config.toml (the Reload config button in the Settings header)", Method: http.MethodPost, Route: "/api/config/reload"},
	{Path: "config schema", Short: "Print the settings schema the Settings page renders", Method: http.MethodGet, Route: "/api/config/schema"},
	// Guard (Security > Guard).
	{Path: "guard budget", Short: "Guard budget state (Security > Guard)", Method: http.MethodGet, Route: "/api/guard/budget"},
	{Path: "guard conformance", Short: "Guard conformance report (Security > Guard)", Method: http.MethodGet, Route: "/api/guard/conformance"},
	{Path: "guard hook-coverage", Short: "Which tools' hooks the guard covers (Security > Coverage)", Method: http.MethodGet, Route: "/api/guard/hook-coverage"},
	// Messages.
	{Path: "messages list", Short: "List messages (Messages page)", Method: http.MethodGet, Route: "/api/messages"},
	{Path: "messages show", Short: "Show one message", Method: http.MethodGet, Route: "/api/messages/{id}", Args: []string{"id"}},
	// Models.
	{Path: "models", Short: "List the models Observer knows, with prices", Method: http.MethodGet, Route: "/api/models"},
	// Notifications (the bell).
	{Path: "notifications list", Short: "List notifications (the bell)", Method: http.MethodGet, Route: "/api/notifications"},
	{
		Path: "notifications set", Short: "Mark notifications (action: read, dismiss, ...) by id", Method: http.MethodPost, Route: "/api/notifications/state",
		Args: []string{"ids..."}, Fields: []dashField{{Flag: "action", JSON: "action", Usage: "what to do with the notifications (as the bell: read, dismiss)"}},
	},
	// Remote access (Settings > Remote).
	{Path: "remote audit", Short: "Remote-access audit log (Remote > Audit)", Method: http.MethodGet, Route: "/api/remote/audit"},
	{Path: "remote selfcheck", Short: "Run the remote-access self check", Method: http.MethodGet, Route: "/api/remote/selfcheck"},
	{Path: "remote sessions list", Short: "List paired remote devices and sessions", Method: http.MethodGet, Route: "/api/remote/sessions"},
	{Path: "remote sessions revoke", Short: "Revoke one remote session by its fingerprint", Method: http.MethodDelete, Route: "/api/remote/sessions/{fingerprint}", Args: []string{"fingerprint"}, Destructive: true},
	{Path: "remote sessions revoke-all", Short: "Revoke every remote session", Method: http.MethodPost, Route: "/api/remote/sessions/revoke-all", Destructive: true},
	// Sandbox refusals (Terminals > refusals).
	{Path: "sandbox refusals", Short: "List what the sandbox refused (Terminals > refusals)", Method: http.MethodGet, Route: "/api/sandbox/refusals"},
	// SDK apps (Your apps > SDK apps). The daemon serves rel's app token
	// routes (sdk_sandbox_routes.go: GET /api/sdk/apps, POST mint, revoke and
	// consent); a token is minted by `observer apps sandbox token mint`. The
	// fork's approve, deny, allow and rm verbs called its request-and-approve
	// routes, which the merge dropped with the fork's SDK app card, so they
	// are not offered.
	{Path: "sdk apps list", Short: "List apps that asked to use the SDK on this machine", Method: http.MethodGet, Route: "GET /api/sdk/apps"},
	{Path: "sdk apps revoke", Short: "Revoke an approved SDK app", Method: http.MethodPost, Route: "/api/sdk/apps/{id}/revoke", Args: []string{"id"}, Destructive: true},
	{Path: "sdk apps consent", Short: "Record consent for an SDK app", Method: http.MethodPost, Route: "/api/sdk/apps/{id}/consent", Args: []string{"id"}},
	// Suggestions page.
	{Path: "suggestions list", Short: "List suggestions (Suggestions page)", Method: http.MethodGet, Route: "/api/suggestions"},
	{
		Path: "suggestions set", Short: "Set a suggestion's state (done, dismissed, snoozed)", Method: http.MethodPost, Route: "/api/suggestions/state",
		Args: []string{"dedup_key"}, Fields: []dashField{{Flag: "status", JSON: "status", Usage: "new state, as the page sets it"}, {Flag: "snooze-days", JSON: "snooze_days", Kind: "int"}},
	},
	// Downloads.
	{Path: "guard evidence", Short: "Download the guard evidence bundle (Security > Coverage)", Method: http.MethodGet, Route: "/api/guard/evidence/download", Download: true},
	{Path: "export-xlsx", Short: "Download the spreadsheet export the dashboard offers", Method: http.MethodGet, Route: "/api/export.xlsx", Download: true, Fields: dashWindowFields},
}

// dashWindowFields are the time-window query flags the analytics pages send.
var dashWindowFields = []dashField{
	{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days (the page's range picker)"},
	{Flag: "project", JSON: "project", Usage: "limit to one project"},
}

// dashVerbRoutePattern is the route as webparity.go keys it: the Route with
// any method prefix kept (a method-split registration) and "{x}" segments
// reduced to the registered subtree prefix when the registration is a bare
// subtree ("/api/action/{id}" -> "/api/action/").
func (v dashVerb) routePath() (method, path string) {
	method, path = v.Method, v.Route
	if m, p, ok := strings.Cut(v.Route, " "); ok {
		method, path = m, p
	}
	return method, path
}

// dashVerbFlags holds one verb's parsed flag values.
type dashVerbFlags struct {
	configPath string
	yes        bool
	outPath    string
	data       string
	query      []string
	strs       map[string]*string
	ints       map[string]*int
	bools      map[string]*bool
	lists      map[string]*[]string
}

// dashUsage is a usage error a verb reports with exit code 2.
type dashUsage struct{ msg string }

func (e dashUsage) Error() string { return e.msg }

// usagef builds a dashUsage.
func usagef(format string, a ...any) error { return dashUsage{msg: fmt.Sprintf(format, a...)} }

// newDashVerbCmd builds one daemon-backed verb.
func newDashVerbCmd(v dashVerb) *cobra.Command {
	use := v.Path[strings.LastIndex(v.Path, " ")+1:]
	for _, a := range v.Args {
		use += " <" + strings.TrimSuffix(a, "...") + ">"
		if strings.HasSuffix(a, "...") {
			use += "..."
		}
	}
	fl := &dashVerbFlags{strs: map[string]*string{}, ints: map[string]*int{}, bools: map[string]*bool{}, lists: map[string]*[]string{}}
	method, route := v.routePath()
	cmd := &cobra.Command{
		Use:   use,
		Short: v.Short,
		Long: v.Short + ".\n\nCalls " + method + " " + route + " on the running daemon for this database,\n" +
			"the same route the dashboard page calls, and prints its JSON answer.\n\n" +
			dashExitCodesHelp,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if v.Destructive && !fl.yes {
				return dashUsageError(cmd, "%s changes this machine; pass --yes to confirm (the page asks too)", v.Path)
			}
			path, body, err := v.buildRequest(cmd, args, fl)
			if err != nil {
				return dashUsageError(cmd, "%v", err)
			}
			resp, err := dashCall(cmd.Context(), fl.configPath, method, path, body)
			if err != nil {
				return dashCallFailed(cmd, err)
			}
			return dashPrint(cmd, resp, fl.outPath)
		},
	}
	v.addFlags(cmd, fl, method)
	return cmd
}

// addFlags registers the verb's flags.
func (v dashVerb) addFlags(cmd *cobra.Command, fl *dashVerbFlags, method string) {
	f := cmd.Flags()
	f.StringVar(&fl.configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	f.StringArrayVarP(&fl.query, "query", "q", nil, "extra query parameter key=value (repeatable), as the page sends")
	if method != http.MethodGet {
		f.StringVar(&fl.data, "data", "", "JSON body fields: an object, @file, or - for stdin (flags win)")
	}
	if v.Destructive {
		f.BoolVar(&fl.yes, "yes", false, "confirm the change")
	}
	if v.Download {
		f.StringVarP(&fl.outPath, "output", "o", "", "write the downloaded file here (else stdout)")
	}
	for _, x := range v.Fields {
		switch x.Kind {
		case "int":
			fl.ints[x.Flag] = f.Int(x.Flag, 0, x.Usage)
		case "bool":
			fl.bools[x.Flag] = f.Bool(x.Flag, false, x.Usage)
		case "strings":
			fl.lists[x.Flag] = f.StringSlice(x.Flag, nil, x.Usage)
		default:
			fl.strs[x.Flag] = f.String(x.Flag, "", x.Usage)
		}
	}
}

// buildRequest turns the arguments and flags into the request path (with
// its query) and, for a non-GET, the JSON body. A returned error is a usage
// error.
func (v dashVerb) buildRequest(cmd *cobra.Command, args []string, fl *dashVerbFlags) (string, []byte, error) {
	method, path := v.routePath()
	fields, path, err := v.argFields(args, path)
	if err != nil {
		return "", nil, err
	}
	// bodyGiven: the save's body came from --data or a field flag (a
	// positional argument names what is saved, never its content).
	bodyGiven := strings.TrimSpace(fl.data) != ""
	for _, x := range v.Fields {
		if !cmd.Flags().Changed(x.Flag) {
			continue
		}
		bodyGiven = true
		switch x.Kind {
		case "int":
			fields[x.JSON] = *fl.ints[x.Flag]
		case "bool":
			fields[x.JSON] = *fl.bools[x.Flag]
		case "strings":
			fields[x.JSON] = *fl.lists[x.Flag]
		default:
			fields[x.JSON] = *fl.strs[x.Flag]
		}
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
	if method == http.MethodGet {
		addQueryFields(q, fields)
	} else {
		payload := map[string]any{}
		if strings.TrimSpace(fl.data) != "" {
			raw, err := readDashData(fl.data)
			if err != nil {
				return "", nil, usagef("--data: %v", err)
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				return "", nil, usagef("--data is not a JSON object: %v", err)
			}
		}
		for k, x := range fields {
			payload[k] = x
		}
		if v.NeedsBody && !bodyGiven {
			return "", nil, usagef("%s replaces what it saves: give the body with --data (or its flags)", v.Path)
		}
		body, _ = json.Marshal(payload) //nolint:errchkjson // strings, ints, bools and decoded JSON always encode
	}
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path, body, nil
}

// argFields fills "{name}" path segments from the positional arguments and
// returns the rest as fields.
func (v dashVerb) argFields(args []string, path string) (map[string]any, string, error) {
	fields := map[string]any{}
	ai := 0
	for _, a := range v.Args {
		if name, ok := strings.CutSuffix(a, "..."); ok {
			if ai >= len(args) {
				return nil, "", usagef("%s needs at least one <%s>", v.Path, name)
			}
			fields[name] = args[ai:]
			ai = len(args)
			break
		}
		if ai >= len(args) {
			return nil, "", usagef("%s needs <%s>", v.Path, a)
		}
		val := strings.TrimSpace(args[ai])
		ai++
		if val == "" {
			return nil, "", usagef("<%s> is empty", a)
		}
		if strings.Contains(path, "{"+a+"}") {
			path = strings.ReplaceAll(path, "{"+a+"}", url.PathEscape(val))
		} else {
			fields[a] = val
		}
	}
	if ai < len(args) {
		return nil, "", usagef("%s takes %d argument(s), got %d", v.Path, ai, len(args))
	}
	return fields, path, nil
}

// addQueryFields adds fields to a GET's query in a stable order.
func addQueryFields(q url.Values, fields map[string]any) {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if list, ok := fields[k].([]string); ok {
			for _, s := range list {
				q.Add(k, s)
			}
			continue
		}
		q.Set(k, fmt.Sprint(fields[k]))
	}
}

// readDashData reads a --data value: inline JSON, @file, or - (stdin).
func readDashData(v string) ([]byte, error) {
	switch {
	case v == "-":
		return io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	case strings.HasPrefix(v, "@"):
		return os.ReadFile(strings.TrimPrefix(v, "@")) //nolint:gosec // G703: the operator names their own body file on their own command line
	default:
		return []byte(v), nil
	}
}

// installDashVerbs adds every dashVerbs row to root, creating missing
// intermediate groups. A row whose full path already exists is a programming
// error (two verbs for one name): it panics, and TestDashVerbsInstall pins it.
func installDashVerbs(root *cobra.Command) {
	for _, v := range dashVerbs {
		parts := strings.Fields(v.Path)
		parent := root
		for _, p := range parts[:len(parts)-1] {
			next := dashChild(parent, p)
			if next == nil {
				next = &cobra.Command{Use: p, Short: "Dashboard " + p + " views and actions"}
				parent.AddCommand(next)
			}
			parent = next
		}
		if dashChild(parent, parts[len(parts)-1]) != nil {
			panic("dashverbs: verb already exists: " + v.Path)
		}
		parent.AddCommand(newDashVerbCmd(v))
	}
}

// dashChild finds parent's direct subcommand called name (or aliased to it).
func dashChild(parent *cobra.Command, name string) *cobra.Command {
	for _, c := range parent.Commands() {
		if c.Name() == name || c.HasAlias(name) {
			return c
		}
	}
	return nil
}

// newAPICmd is `observer api`: the generic caller of any dashboard route the
// web UI uses ("gh api" for the local dashboard), for a route whose named
// verb is still on the parity TODO list (webparity.go) and for scripts. Same
// daemon, same route, same guards and permission as the page.
func newAPICmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "api",
		Short: "Call any local dashboard API route the web UI uses (JSON out)",
		Long: "Calls a route of the running daemon's dashboard for this database, exactly\n" +
			"as the web UI does, and prints its JSON answer.\n\n" +
			"  observer api get /api/status\n" +
			"  observer api post /api/config/reload\n" +
			"  observer api routes            # every route and its named CLI verb\n\n" +
			dashExitCodesHelp,
	}
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		cmd.AddCommand(newAPIMethodCmd(m))
	}
	cmd.AddCommand(newAPIRoutesCmd())
	return cmd
}

// newAPIMethodCmd is `observer api <method> <path>`.
func newAPIMethodCmd(method string) *cobra.Command {
	var (
		configPath string
		data       string
		outPath    string
		yes        bool
	)
	cmd := &cobra.Command{
		Use:   strings.ToLower(method) + " <path>",
		Short: method + " a dashboard API route",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 || !strings.HasPrefix(args[0], "/api/") {
				return dashUsageError(cmd, "api %s takes one path starting with /api/", strings.ToLower(method))
			}
			if method == http.MethodDelete && !yes {
				return dashUsageError(cmd, "api delete changes this machine; pass --yes to confirm")
			}
			var body []byte
			if method != http.MethodGet {
				body = []byte("{}")
				if strings.TrimSpace(data) != "" {
					raw, err := readDashData(data)
					if err != nil {
						return dashUsageError(cmd, "--data: %v", err)
					}
					if !json.Valid(raw) {
						return dashUsageError(cmd, "--data is not valid JSON")
					}
					body = raw
				}
			}
			resp, err := dashCall(cmd.Context(), configPath, method, args[0], body)
			if err != nil {
				return dashCallFailed(cmd, err)
			}
			return dashPrint(cmd, resp, outPath)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "write a non-JSON answer (a download) to this file")
	if method != http.MethodGet {
		cmd.Flags().StringVar(&data, "data", "", "JSON body: inline, @file, or - for stdin (default {})")
	}
	if method == http.MethodDelete {
		cmd.Flags().BoolVar(&yes, "yes", false, "confirm the deletion")
	}
	return cmd
}

// newAPIRoutesCmd is `observer api routes`: the web/CLI parity table.
func newAPIRoutesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "routes",
		Short: "List every dashboard route the web UI uses and its CLI verb",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type row struct {
				Route  string   `json:"route"`
				Verb   string   `json:"verb,omitempty"`
				Also   []string `json:"also,omitempty"`
				Exempt string   `json:"exempt,omitempty"`
				TODO   string   `json:"todo,omitempty"`
			}
			keys := make([]string, 0, len(dashboardWebParity))
			for k := range dashboardWebParity {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			rows := make([]row, 0, len(keys))
			for _, k := range keys {
				p := dashboardWebParity[k]
				r := row{Route: k, Exempt: p.Exempt, TODO: p.TODO}
				if p.Verb != "" {
					r.Verb = "observer " + p.Verb
				}
				for _, a := range p.Also {
					r.Also = append(r.Also, "observer "+a)
				}
				rows = append(rows, r)
			}
			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(rows)
			}
			for _, r := range rows {
				switch {
				case r.Verb != "":
					fmt.Fprintf(w, "%-55s %s\n", r.Route, strings.Join(append([]string{r.Verb}, r.Also...), " | "))
				case r.Exempt != "":
					fmt.Fprintf(w, "%-55s (browser only: %s)\n", r.Route, r.Exempt)
				default:
					fmt.Fprintf(w, "%-55s observer api ... (named verb TODO: %s)\n", r.Route, r.TODO)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the table as JSON")
	return cmd
}
