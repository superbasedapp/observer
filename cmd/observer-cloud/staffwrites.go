package main

import (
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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
)

// staffwrites.go: the staff console's writes from the CLI (L3, 2026-12-06),
// through a STAFF DEVICE LOGIN (internal/cloudserver/api/staffdevice.go):
//
//	observer-cloud staff login         start a sign-in, print the console URL and
//	                                   code, poll, store the session 0600
//	observer-cloud staff logout        revoke the session row, forget the file
//	observer-cloud staff availability set|delete|issue|cancel
//	observer-cloud staff orgs component set
//
// The session is a staff session of the staff member who approved the
// sign-in in the console with a new passkey assertion: their role, their
// name on every staff_actions row, the browser's 15-minute write window
// from that assertion and at most a browser session's life. Every write
// sends the session cookie, the staff CSRF header and a required --reason;
// the console's own checks (role, freshness, CSRF, reason, the issue
// preconditions) decide, as in the browser. Destructive writes need --yes.
// An agent's shell is denied every write verb and the login (guard R-115,
// internal/policy/rules_staffconsole.go), and every read or write of the
// session file.
//
// Exit codes (the scheme of `observer api`, docs/cli-web-parity.md): 0 ok,
// 1 error, 2 usage, 3 not found (404), 4 refused (401/403/409/429, a refused
// or expired sign-in), 5 upstream failure (5xx, no answer).

// Exit codes of the staff console verbs.
const (
	staffExitOK       = 0
	staffExitFailed   = 1
	staffExitUsage    = 2
	staffExitNotFound = 3
	staffExitRefused  = 4
	staffExitUpstream = 5
)

// staffExitCodesHelp is the exit-code paragraph of the staff verbs' help.
const staffExitCodesHelp = "Exit codes: 0 ok, 1 error, 2 usage, 3 not found (HTTP 404), 4 refused\n" +
	"(HTTP 401/403/409/429: signed out, the role, a passkey approval older than\n" +
	"15 minutes, a conflict), 5 upstream failure (5xx, no answer)."

// staffExitForStatus maps an HTTP status onto the exit code.
func staffExitForStatus(status int) int {
	switch {
	case status >= 200 && status < 300:
		return staffExitOK
	case status == http.StatusNotFound || status == http.StatusGone:
		return staffExitNotFound
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusConflict ||
		status == http.StatusLocked || status == http.StatusTooManyRequests:
		return staffExitRefused
	case status >= 500:
		return staffExitUpstream
	}
	return staffExitFailed
}

// staffExit is an exit code with its message for main.
func staffExit(code int, format string, a ...any) error {
	return &exitCodeError{code: code, msg: fmt.Sprintf(format, a...)}
}

// staffTransportExit is the exit code of a request that got no answer.
func staffTransportExit(err error) int {
	var ue *url.Error
	var ne net.Error
	if errors.As(err, &ue) || errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, io.ErrUnexpectedEOF) {
		return staffExitUpstream
	}
	return staffExitFailed
}

// staffSessionFileName is the session file's base name. The guard denies an
// agent every read and write of it (pattern **/sbo-staff-session-v1.*).
const staffSessionFileName = "sbo-staff-session-v1.json"

// staffSessionFile is the stored device session.
type staffSessionFile struct {
	BaseURL     string `json:"base_url"`
	CookieName  string `json:"cookie_name"`
	Session     string `json:"session"`
	CSRFToken   string `json:"csrf_token"`
	CSRFHeader  string `json:"csrf_header"`
	StaffID     string `json:"staff_id"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	FreshUntil  string `json:"fresh_until"`
	ExpiresAt   string `json:"expires_at"`
}

// defaultStaffSessionPath is <user config dir>/observer-cloud/<file>.
func defaultStaffSessionPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "observer-cloud", staffSessionFileName)
}

// staffConsoleBase resolves the staff console origin: --url, then
// SBCI_STAFF_BASE_URL, then the default host. Plain http only to loopback.
func staffConsoleBase(flag string) (string, error) {
	raw := strings.TrimSpace(flag)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv(envStaffBaseURL))
	}
	if raw == "" {
		raw = api.DefaultStaffBaseURL
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", fmt.Errorf("--url %q is not a staff console origin (https://host)", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("--url %q: plain http only to loopback", raw)
		}
	default:
		return "", fmt.Errorf("--url %q is not https", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

// staffHTTP is the staff verbs' client seam (tests replace it). No
// redirects: a staff answer is never a redirect, and the cookie must not
// follow one.
var staffHTTP = func(req *http.Request) (*http.Response, error) {
	c := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c.Do(req) //nolint:gosec // G704: the staff console origin the operator named
}

// staffSleep is the poll wait (tests replace it).
var staffSleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// staffPost sends a pre-session JSON request and decodes the answer.
func staffPost(ctx context.Context, base, path string, body any) (int, map[string]any, error) {
	b, _ := json.Marshal(body) //nolint:errchkjson // maps of strings
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := staffHTTP(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := map[string]any{}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// newStaffLoginCmd is `observer-cloud staff login`.
func newStaffLoginCmd() *cobra.Command {
	var baseFlag, sessionFile, client string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "sign this CLI in to the staff console (approved in the console with your passkey)",
		Long: "Starts a staff device login: prints the staff console's approval page and a code.\n" +
			"Open the page where you are signed in to the staff console, check the code and the\n" +
			"address it shows, and approve with your passkey. The CLI then stores a staff session\n" +
			"of yours (0600) for the write verbs: your role, your name in the action log, writes\n" +
			"for 15 minutes after the approval, at most a browser session's life.\n\n" + staffExitCodesHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			base, err := staffConsoleBase(baseFlag)
			if err != nil {
				return staffExit(staffExitUsage, "%v", err)
			}
			if sessionFile == "" {
				sessionFile = defaultStaffSessionPath()
			}
			if client == "" {
				host, _ := os.Hostname()
				client = "observer-cloud staff login on " + host
			}
			ctx := cmd.Context()
			st, code, err := staffPost(ctx, base, "/staff/auth/device/code", map[string]string{"client_id": client})
			if err != nil {
				return staffExit(staffTransportExit(err), "staff login: the staff console at %s did not answer: %v", base, err)
			}
			if st != http.StatusOK {
				return staffExit(staffExitForStatus(st), "staff login: the staff console answered HTTP %d: %s %s", st, str(code, "error"), str(code, "error_description"))
			}
			device, user := str(code, "device_code"), str(code, "user_code")
			interval := 3 * time.Second
			if n, ok := code["interval"].(float64); ok && n >= 1 {
				interval = time.Duration(n) * time.Second
			}
			expires := 10 * time.Minute
			if n, ok := code["expires_in"].(float64); ok && n >= 1 {
				expires = time.Duration(n) * time.Second
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Open %s\nwhere you are signed in to the staff console, check that the code is %s and that the\naddress shown is yours, and approve with your passkey. Waiting (%s)...\n",
				str(code, "verification_uri_complete"), user, expires.Round(time.Minute))
			deadline := time.Now().Add(expires)
			for {
				if err := staffSleep(ctx, interval); err != nil {
					return staffExit(staffExitFailed, "staff login: %v", err)
				}
				st, tok, err := staffPost(ctx, base, "/staff/auth/device/token", map[string]string{
					"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": device,
				})
				if err != nil {
					return staffExit(staffTransportExit(err), "staff login: the staff console did not answer: %v", err)
				}
				if st == http.StatusOK {
					f := staffSessionFile{
						BaseURL: base, CookieName: str(tok, "cookie_name"), Session: str(tok, "session"),
						CSRFToken: str(tok, "csrf_token"), CSRFHeader: str(tok, "csrf_header"), StaffID: str(tok, "staff_id"),
						DisplayName: str(tok, "display_name"), Role: str(tok, "role"),
						FreshUntil: str(tok, "fresh_until"), ExpiresAt: str(tok, "expires_at"),
					}
					if f.Session == "" || f.CookieName == "" || f.CSRFToken == "" {
						return staffExit(staffExitFailed, "staff login: the staff console's answer has no session")
					}
					if err := writeStaffSession(sessionFile, f); err != nil {
						return staffExit(staffExitFailed, "staff login: %v", err)
					}
					fmt.Fprintf(cmd.ErrOrStderr(), "signed in as %s (%s, %s); writes allowed until %s; session stored in %s\n",
						f.DisplayName, f.StaffID, f.Role, f.FreshUntil, sessionFile)
					printStaffJSON(cmd.OutOrStdout(), mustJSON(map[string]string{
						"staff_id": f.StaffID, "display_name": f.DisplayName, "role": f.Role,
						"fresh_until": f.FreshUntil, "expires_at": f.ExpiresAt, "session_file": sessionFile,
					}))
					return nil
				}
				switch e := str(tok, "error"); e {
				case "authorization_pending":
				case "slow_down":
					interval += 5 * time.Second
				case "access_denied", "expired_token", "invalid_grant":
					return staffExit(staffExitRefused, "staff login: %s: %s", e, str(tok, "error_description"))
				default:
					return staffExit(staffExitForStatus(st), "staff login: HTTP %d %s: %s", st, e, str(tok, "error_description"))
				}
				if time.Now().After(deadline) {
					return staffExit(staffExitRefused, "staff login: not approved in time; run it again")
				}
			}
		},
	}
	cmd.Flags().StringVar(&baseFlag, "url", "", "staff console origin (default $"+envStaffBaseURL+", else "+api.DefaultStaffBaseURL+")")
	cmd.Flags().StringVar(&sessionFile, "session-file", "", "where to store the session (default <config dir>/observer-cloud/"+staffSessionFileName+")")
	cmd.Flags().StringVar(&client, "client", "", "what the approval page calls this CLI (default: observer-cloud staff login on <hostname>)")
	return cmd
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v) //nolint:errchkjson // strings
	return b
}

// writeStaffSession stores the session 0600 in a 0700 directory.
func writeStaffSession(path string, f staffSessionFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readStaffSession loads the stored session.
func readStaffSession(path string) (staffSessionFile, error) {
	if path == "" {
		path = defaultStaffSessionPath()
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own session file
	if errors.Is(err, os.ErrNotExist) {
		return staffSessionFile{}, fmt.Errorf("not signed in to the staff console: run `observer-cloud staff login` (no %s)", path)
	}
	if err != nil {
		return staffSessionFile{}, err
	}
	var f staffSessionFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Session == "" || f.BaseURL == "" || f.CookieName == "" {
		return staffSessionFile{}, fmt.Errorf("%s is not a staff session; run `observer-cloud staff login` again", path)
	}
	if f.CSRFHeader == "" {
		f.CSRFHeader = "X-SBCI-Staff-CSRF"
	}
	return f, nil
}

// staffSessionCall sends one request with the stored session: the cookie, the
// staff CSRF header on a write, JSON both ways.
func staffSessionCall(ctx context.Context, f staffSessionFile, method, path string, body any) (int, []byte, error) {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.BaseURL+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	//nolint:gosec // G124: the request half of the staff session, not a cookie this process sets
	req.AddCookie(&http.Cookie{Name: f.CookieName, Value: f.Session})
	if method != http.MethodGet {
		req.Header.Set(f.CSRFHeader, f.CSRFToken)
	}
	resp, err := staffHTTP(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, raw, err
}

// newStaffLogoutCmd is `observer-cloud staff logout`.
func newStaffLogoutCmd() *cobra.Command {
	var sessionFile string
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "revoke this CLI's staff session and forget it",
		Long:  "Signs the stored staff device session out (the console revokes its row) and\ndeletes the session file.\n\n" + staffExitCodesHelp,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if sessionFile == "" {
				sessionFile = defaultStaffSessionPath()
			}
			f, err := readStaffSession(sessionFile)
			if err != nil {
				return staffExit(staffExitRefused, "staff logout: %v", err)
			}
			st, _, err := staffSessionCall(cmd.Context(), f, http.MethodPost, "/staff/auth/logout", nil)
			if err != nil {
				return staffExit(staffTransportExit(err), "staff logout: the staff console did not answer (the session file is kept): %v", err)
			}
			// 204 revoked; 401 the session had already ended.
			if st != http.StatusNoContent && st != http.StatusUnauthorized {
				return staffExit(staffExitForStatus(st), "staff logout: the staff console answered HTTP %d (the session file is kept)", st)
			}
			if err := os.Remove(sessionFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return staffExit(staffExitFailed, "staff logout: %v", err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "staff session of %s revoked and %s removed\n", f.DisplayName, sessionFile)
			return nil
		},
	}
	cmd.Flags().StringVar(&sessionFile, "session-file", "", "the session file (default <config dir>/observer-cloud/"+staffSessionFileName+")")
	return cmd
}

// staffWriteVerb is one staff console write.
type staffWriteVerb struct {
	// Path is under `observer-cloud staff`.
	Path   string
	Short  string
	Method string
	// Route is the console route; {name} segments come from Args of the
	// same name.
	Route string
	Args  []string
	// Destructive writes need --yes.
	Destructive bool
}

// staffWriteVerbs is every staff console write (staffparity_test.go maps
// each write route to one; the guard denies each to an agent's shell,
// TestEveryStaffWriteVerbIsGuarded).
var staffWriteVerbs = []staffWriteVerb{
	{
		Path: "availability set", Short: "set an availability input (console Availability screen)", Method: http.MethodPut,
		Route: "/staff/api/availability/{section}/{key}", Args: []string{"section", "key"},
	},
	{
		Path: "availability delete", Short: "remove an availability input (console Availability screen)", Method: http.MethodDelete,
		Route: "/staff/api/availability/{section}/{key}", Args: []string{"section", "key"}, Destructive: true,
	},
	{
		Path: "availability issue", Short: "ask the control plane to sign and deliver the previewed envelope (console Availability screen)", Method: http.MethodPost,
		Route: "/staff/api/availability/issue", Destructive: true,
	},
	{
		Path: "availability cancel", Short: "cancel a pending issue request (console Availability screen)", Method: http.MethodPost,
		Route: "/staff/api/availability/issue/{id}/cancel", Args: []string{"id"}, Destructive: true,
	},
	{
		Path: "orgs component set", Short: "turn one org's component on or off (console Orgs screen)", Method: http.MethodPut,
		Route: "/staff/api/orgs/{id}/components/{component}", Args: []string{"id", "component"},
	},
}

// newStaffWriteCmd builds one write verb.
func newStaffWriteCmd(v staffWriteVerb) *cobra.Command {
	use := v.Path[strings.LastIndex(v.Path, " ")+1:]
	for _, a := range v.Args {
		use += " <" + a + ">"
	}
	var reason, sessionFile, value, digest string
	var baseVersion int64
	var yes, on, off bool
	cmd := &cobra.Command{
		Use:   use,
		Short: v.Short,
		Long: v.Short + ".\n\nSends " + v.Method + " " + v.Route + " to the staff console with the staff session of\n" +
			"`observer-cloud staff login` (cookie and CSRF header), the same route the console\n" +
			"calls; the console checks your role, that the approving passkey assertion is under\n" +
			"15 minutes old, and the reason, and logs the change under your name.\n\n" + staffExitCodesHelp,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != len(v.Args) {
				return staffExit(staffExitUsage, "staff %s takes %d argument(s) (%s), got %d", v.Path, len(v.Args), strings.Join(v.Args, ", "), len(args))
			}
			if strings.TrimSpace(reason) == "" {
				return staffExit(staffExitUsage, "staff %s needs --reason (every staff change is logged with one)", v.Path)
			}
			body := map[string]any{"reason": reason}
			switch v.Path {
			case "availability set":
				raw, err := readStaffValue(value, cmd.InOrStdin())
				if err != nil {
					return staffExit(staffExitUsage, "--value: %v", err)
				}
				body["value"] = raw
			case "availability issue":
				if digest == "" || !cmd.Flags().Changed("base-version") {
					return staffExit(staffExitUsage, "availability issue needs --inputs-digest and --base-version from `observer-cloud staff availability preview` (the change you reviewed)")
				}
				body["inputs_digest"], body["base_version"] = digest, baseVersion
			case "orgs component set":
				if on == off {
					return staffExit(staffExitUsage, "orgs component set needs exactly one of --on or --off")
				}
				body["on"] = on
			}
			destructive := v.Destructive || (v.Path == "orgs component set" && off)
			if destructive && !yes {
				return staffExit(staffExitUsage, "staff %s changes the platform; pass --yes to confirm (the console asks too)", v.Path)
			}
			path := v.Route
			for i, a := range v.Args {
				arg := strings.TrimSpace(args[i])
				if arg == "" || strings.ContainsAny(arg, "/?#%") {
					return staffExit(staffExitUsage, "<%s> %q is not valid", a, args[i])
				}
				path = strings.Replace(path, "{"+a+"}", url.PathEscape(arg), 1)
			}
			f, err := readStaffSession(sessionFile)
			if err != nil {
				return staffExit(staffExitRefused, "staff %s: %v", v.Path, err)
			}
			st, raw, err := staffSessionCall(cmd.Context(), f, v.Method, path, body)
			if err != nil {
				return staffExit(staffTransportExit(err), "staff %s: the staff console did not answer: %v", v.Path, err)
			}
			printStaffJSON(cmd.OutOrStdout(), raw)
			if code := staffExitForStatus(st); code != staffExitOK {
				hint := ""
				switch {
				case bytes.Contains(raw, []byte("reauth_required")):
					hint = " (the passkey approval is older than 15 minutes: run `observer-cloud staff login` again)"
				case st == http.StatusUnauthorized:
					hint = " (the staff session ended: run `observer-cloud staff login`)"
				}
				return staffExit(code, "staff %s: the staff console answered HTTP %d%s", v.Path, st, hint)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&reason, "reason", "", "why (required; logged with the change)")
	f.StringVar(&sessionFile, "session-file", "", "the session file (default <config dir>/observer-cloud/"+staffSessionFileName+")")
	switch v.Path {
	case "availability set":
		f.StringVar(&value, "value", "", "the input's JSON object: inline, @file, or - for stdin")
	case "availability issue":
		f.StringVar(&digest, "inputs-digest", "", "the inputs digest of the preview you reviewed")
		f.Int64Var(&baseVersion, "base-version", 0, "the base version of the preview you reviewed")
	case "orgs component set":
		f.BoolVar(&on, "on", false, "turn the component on for the org")
		f.BoolVar(&off, "off", false, "turn the component off for the org (needs --yes)")
	}
	if v.Destructive || v.Path == "orgs component set" {
		f.BoolVar(&yes, "yes", false, "confirm the change")
	}
	return cmd
}

// readStaffValue reads --value: inline JSON, @file or - (stdin); it must be
// a JSON object.
func readStaffValue(v string, stdin io.Reader) (json.RawMessage, error) {
	var raw []byte
	var err error
	switch {
	case v == "":
		return nil, errors.New("required (a JSON object)")
	case v == "-":
		raw, err = io.ReadAll(io.LimitReader(stdin, 1<<20))
	case strings.HasPrefix(v, "@"):
		raw, err = os.ReadFile(strings.TrimPrefix(v, "@")) //nolint:gosec // G304: the operator names their own file
	default:
		raw = []byte(v)
	}
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	return json.RawMessage(bytes.TrimSpace(raw)), nil
}

// installStaffWriteVerbs adds login, logout and the write verbs under staff.
func installStaffWriteVerbs(staff *cobra.Command) {
	staff.AddCommand(newStaffLoginCmd(), newStaffLogoutCmd())
	for _, v := range staffWriteVerbs {
		parts := strings.Fields(v.Path)
		parent := staff
		for _, p := range parts[:len(parts)-1] {
			var next *cobra.Command
			for _, c := range parent.Commands() {
				if c.Name() == p {
					next = c
				}
			}
			if next == nil {
				next = &cobra.Command{Use: p, Short: "staff console " + p + " actions"}
				parent.AddCommand(next)
			}
			parent = next
		}
		parent.AddCommand(newStaffWriteCmd(v))
	}
}
