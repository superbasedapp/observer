//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_open.go is "Open in SandHold" (SandHold decision
// 2026-12-01): the SandHold card's button and `observer sandbox open` open
// the node's portal in the browser already signed in as the person this
// machine is connected as. The daemon (or the command) asks the node for a
// single-use sign-in link with the connection it already has
// (sandholdAPIFor, the whoami verb's client): an org member's short-lived
// DPoP-bound token from the org, or the account's key (saved, or
// SANDHOLD_API_KEY). Only the link goes to the browser; it works once,
// within a minute, and its code rides in the URL fragment, never in a query
// string, so no server log keeps it. The key and the token never reach the
// browser. A node older than the link answers 404, and the portal's plain
// address is opened instead, with a note that says what the person will
// meet there.
//
//   - POST /api/terminal/sandbox/sandhold/open {"page"?} answers
//     {"url", "signed_in", "expires_at"?, "note"?, "node", "via"}.
//
// The route follows the other SandHold routes' rules: owner-local, the
// confirm token with its cookie and a JSON body, refused when an AI agent's
// process sent it (a sign-in link is the person's session; the guard's R-165
// rows deny the route and the verb too). Nothing here is logged.

// sandholdOpenClient is what the node is told the link is for (its org's
// Activity reads "signed in to the portal from Observer on <host>").
var sandholdOpenClient = func() string { return sandholdClientID(os.Hostname) }

// sandholdOpenView is the answer of an open.
type sandholdOpenView struct {
	URL string `json:"url"`
	// SignedIn: url signs the person in (once, before ExpiresAt). False:
	// url is the portal's plain address and Note says why.
	SignedIn  bool   `json:"signed_in"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Note      string `json:"note,omitempty"`
	Node      string `json:"node"`
	// Via is how this machine reaches the node: key, org or env.
	Via string `json:"via"`
}

// errSandholdOpenNotConnected is a machine with no usable connection to a
// node.
var errSandholdOpenNotConnected = errors.New("this machine is not connected to a SandHold node")

// sandholdOldNodeNote is what the person meets when the node cannot sign
// them in: the portal's own sign-in page.
func sandholdOldNodeNote(via string) string {
	if via == "org" {
		return "This node is older than the sign-in link Observer asks for, so its portal opens at the sign-in page, where an org member connected through the org cannot sign in yet. Ask the node's operator to update the node."
	}
	return "This node is older than the sign-in link Observer asks for, so its portal opens at the sign-in page: sign in there as you usually do."
}

// sandholdOpenPortal asks the connected node for a portal sign-in link
// landing on page ("" for the overview). Every error it returns, but the
// not-connected sentinel, has the connection's secrets taken out already
// (sandholdOpenRedact), so no caller can print one (N2, v1.49.1 round 2).
func sandholdOpenPortal(ctx context.Context, obs, page string) (sandholdOpenView, error) {
	if !sandhold.ValidPortalPage(page) {
		return sandholdOpenView{}, fmt.Errorf("%q is not a portal page; give a path such as /sandboxes", sandhold.PlainLine(page))
	}
	place := sandholdPlace(obs, time.Now())
	c, cred, err := sandholdAPIFor(obs)
	if errors.Is(err, sandboxremote.ErrCredentialMissing) {
		return sandholdOpenView{}, errSandholdOpenNotConnected
	}
	secrets := cred.Secrets()
	if err != nil {
		return sandholdOpenView{}, sandholdOpenRedact(err, secrets)
	}
	v := sandholdOpenView{Node: c.URL, Via: place.Via}
	link, err := c.PortalHandoff(ctx, page, sandholdOpenClient())
	if errors.Is(err, sandhold.ErrNoPortalHandoff) {
		v.URL, v.Note = sandhold.PortalURL(c.URL, page), sandholdOldNodeNote(v.Via)
		return v, nil
	}
	if err != nil {
		return sandholdOpenView{}, sandholdOpenRedact(err, secrets)
	}
	v.URL, v.SignedIn = link.URL, true
	if !link.ExpiresAt.IsZero() {
		v.ExpiresAt = link.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return v, nil
}

// sandholdOpenError is an error leaving sandholdOpenPortal: its text has the
// connection's secrets taken out, and a node's refusal (a
// *sandhold.APIError) is carried as a copy with them taken out of its
// message and fix as well, so errors.As still finds it.
type sandholdOpenError struct {
	msg string
	api *sandhold.APIError
}

func (e *sandholdOpenError) Error() string { return e.msg }

// Unwrap is the redacted refusal, if the node sent one.
func (e *sandholdOpenError) Unwrap() error {
	if e.api == nil {
		return nil
	}
	return e.api
}

// sandholdOpenRedact takes secrets out of err (nil and the not-connected
// sentinel pass through as they are: neither carries one).
func sandholdOpenRedact(err error, secrets []string) error {
	if err == nil || errors.Is(err, errSandholdOpenNotConnected) {
		return err
	}
	out := &sandholdOpenError{msg: sandboxremote.Redact(err.Error(), secrets)}
	var ae *sandhold.APIError
	if errors.As(err, &ae) {
		c := *ae
		c.Msg = sandboxremote.Redact(c.Msg, secrets)
		c.Fix = sandboxremote.Redact(c.Fix, secrets)
		c.Code = sandboxremote.Redact(c.Code, secrets)
		out.api = &c
	}
	return out
}

// sandholdOpenRoute is the card's Open in SandHold button.
func sandholdOpenRoute(configPath string, caller sandholdCaller) dashapi.ExtraRoute {
	return dashapi.ExtraRoute{
		Pattern: "POST /api/terminal/sandbox/sandhold/open", Capability: dashapi.CapabilityLocal,
		Section: dashapi.Section("terminals"), Handler: sandholdOpenHandler(configPath, caller),
	}
}

func sandholdOpenHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdOpenAgentRefused(w, r, caller) {
			return
		}
		var body struct {
			Page string `json:"page"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the request body is not {\"page\": \"/<portal page>\"}"})
			return
		}
		if !sandhold.ValidPortalPage(body.Page) {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the page is not one of the portal's pages", "fix": "give a path such as /sandboxes, or none"})
			return
		}
		c, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": "load config: " + sandhold.PlainLine(err.Error())})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), sandholdNodeTimeout)
		defer cancel()
		v, err := sandholdOpenPortal(ctx, sandholdObserverDir(c), body.Page)
		switch {
		case errors.Is(err, errSandholdOpenNotConnected):
			sandholdDashJSON(w, http.StatusConflict, map[string]string{
				"error": err.Error(),
				"fix":   "press Connect on Terminals > Sandboxes, or run " + sandholdConnectCommand,
			})
		case err != nil:
			sandholdOpenNodeError(w, err)
		default:
			sandholdDashJSON(w, http.StatusOK, v)
		}
	}
}

// sandholdOpenNodeError writes a failed call: the node's refusal in its own
// words (why and the fix) as 422, anything else as 502, each redacted of
// the credential's secrets.
func sandholdOpenNodeError(w http.ResponseWriter, err error) {
	plain := sandhold.PlainLine // err is redacted already (sandholdOpenRedact)
	var ae *sandhold.APIError
	if errors.As(err, &ae) {
		sandholdDashJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": plain(ae.Msg), "fix": plain(ae.Fix), "node_status": ae.Status, "code": ae.Code})
		return
	}
	sandholdDashJSON(w, http.StatusBadGateway, map[string]string{"error": plain(err.Error())})
}

// sandholdOpenAgentRefused refuses an open an AI agent's process sent: the
// link is a signed-in portal session, the person's alone.
func sandholdOpenAgentRefused(w http.ResponseWriter, r *http.Request, caller sandholdCaller) bool {
	if caller == nil {
		return false
	}
	client, server := sandholdRequestEnds(r)
	if who, _ := caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	sandholdDashJSON(w, http.StatusForbidden, map[string]string{
		"error": "An AI agent asked to open the SandHold portal signed in. Only a person opens it.",
		"fix":   "Press Open in SandHold on the SandHold card in Terminals > Settings > Sandboxes yourself.",
		"code":  "agent_initiated",
	})
	return true
}

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxOpenCmd)
}

func newSandboxOpenCmd() *cobra.Command {
	var (
		cfgPath   string
		page      string
		noBrowser bool
	)
	cmd := &cobra.Command{
		Use:   "open",
		Short: "Open the connected SandHold node's portal in your browser, signed in as this machine's SandHold account or org member",
		Long: "Open the connected SandHold node's portal in your browser, already signed in. The dashboard's Open in SandHold button\n" +
			"(the SandHold card in Terminals > Settings > Sandboxes) does the same.\n\n" +
			"Observer asks the node for a sign-in link with the connection this machine has: for an org member, a short-lived token\n" +
			"from your org; for an account, the key Observer keeps (or SANDHOLD_API_KEY). The link works once, within a minute,\n" +
			"and carries neither the key nor a token. A node older than this link opens at its sign-in page instead, and Observer\n" +
			"says so.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox open: %w", err)
			}
			if noBrowser {
				deps.openBrowser = nil
			}
			return runSandholdOpen(cmd.Context(), cmd.OutOrStdout(), deps, page)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().StringVar(&page, "page", "", "the portal page to land on, such as /sandboxes (default: its overview)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the link without opening a browser (it works once, within a minute)")
	return cmd
}

// runSandholdOpen is `observer sandbox open`.
func runSandholdOpen(ctx context.Context, w io.Writer, deps sandholdDeps, page string) error {
	out := sandhold.PlainWriter(w)
	page = strings.TrimSpace(page)
	if page != "" && !strings.HasPrefix(page, "/") {
		page = "/" + page
	}
	ctx, cancel := context.WithTimeout(ctx, sandholdNodeTimeout)
	defer cancel()
	v, err := sandholdOpenPortal(ctx, deps.observerDir, page)
	if errors.Is(err, errSandholdOpenNotConnected) {
		return fmt.Errorf("sandbox open: %w; connect with `%s` first", err, sandholdConnectCommand)
	}
	if err != nil {
		return fmt.Errorf("sandbox open: %s", err.Error())
	}
	if v.SignedIn {
		_, _ = fmt.Fprintf(out, "Opening %s's portal, signed in (the link works once, within a minute).\n", v.Node)
	} else {
		_, _ = fmt.Fprintln(out, v.Note)
	}
	if deps.openBrowser != nil && sandholdBrowserSafe.MatchString(v.URL) {
		deps.openBrowser(v.URL)
		return nil
	}
	_, _ = fmt.Fprintf(out, "Open this in your browser: %s\n", v.URL)
	return nil
}
