//go:build !sbo_omit_telemetry

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_view.go: seeing your own usage telemetry in a browser (Rahul,
// 2026-12-09: "Users should see their own telemetry ... publicly available,
// but protected with their tokens as well. But they will see only their data
// and run reports on that").
//
// This machine asks the telemetry server for a view token (sbv-..., made
// over the device-key lane, so only this machine can make one). The token is
// read-only, expires, and can be revoked; it opens the server's
// /me/telemetry/ page showing this machine's telemetry, or the telemetry of
// the machines you linked (scope "group"). The page gets the token in the
// URL fragment, which a browser never sends to a server and the page removes
// at once; it is never put in a query string or a log line here.
//
// The network half is telemetry_view_cloud.go (cloud telemetry lane); a
// build without cloud.intelligence gets telemetry_view_omit.go.

// telemetryViewPath is the server's page for a view token.
const telemetryViewPath = "/me/telemetry/"

// Lifetimes: the dashboard's "Open my telemetry" makes a one-day token; the
// CLI defaults to a week; the server allows 5 minutes to 30 days.
const (
	telemetryViewOpenTTL = 24 * time.Hour
	telemetryViewCLITTL  = 7 * 24 * time.Hour
	telemetryViewMaxTTL  = 30 * 24 * time.Hour
	telemetryViewMinTTL  = 5 * time.Minute
)

// telemetryViewToken is one view token as Observer shows it.
type telemetryViewToken struct {
	ID         string     `json:"id"`
	Scope      string     `json:"scope"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// telemetryViewState is this machine's view tokens.
type telemetryViewState struct {
	// Supported is false when view tokens cannot be used here; Reason says
	// why in words a person can act on.
	Supported bool                 `json:"supported"`
	Reason    string               `json:"reason,omitempty"`
	Tokens    []telemetryViewToken `json:"tokens"`
	WebURL    string               `json:"web_url,omitempty"`
	Endpoint  string               `json:"endpoint,omitempty"`
}

// telemetryViewMinted is a freshly made token. Token and OpenURL are shown
// once; OpenURL carries the token in its fragment only.
type telemetryViewMinted struct {
	telemetryViewState
	Token   string             `json:"token"`
	OpenURL string             `json:"open_url"`
	Info    telemetryViewToken `json:"info"`
}

// errTelemetryViewUnavailable wraps every "cannot be used here" refusal.
var errTelemetryViewUnavailable = errors.New("view tokens are not available")

// telemetryViewWebURL is the server's page.
func telemetryViewWebURL(cfg config.Config, path string) string {
	if path == "" {
		path = telemetryViewPath
	}
	return strings.TrimRight(cfg.Telemetry.EffectiveEndpoint(), "/") + path
}

// telemetryViewOpenURL puts the token in the fragment of the page's URL,
// never in its query string.
func telemetryViewOpenURL(webURL, token string) string {
	u := webURL
	if i := strings.IndexByte(u, '#'); i >= 0 {
		u = u[:i]
	}
	return u + "#" + url.Values{"token": {token}}.Encode()
}

// telemetryViewPrecheck says why view tokens cannot be used with cfg, or "".
// It makes no network call. View tokens need usage telemetry on (TEL-1): with
// it off or the kill switch on, nothing is asked of the server, so opening
// Settings never creates a server record.
func telemetryViewPrecheck(cfg config.Config) string {
	switch {
	case telemetryLoadToken(cfg) != "":
		return "This machine sends usage telemetry to a self-hosted telemetry server it was registered with; that server keeps its own records and its own sign-in. Viewing your telemetry with a view token is part of the default telemetry service."
	case !telemetryShouldStart(cfg):
		return "Turn usage telemetry on to view your telemetry in a browser."
	}
	return ""
}

// parseTelemetryViewTTL reads "24h", "90m" or "7d".
func parseTelemetryViewTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, fmt.Errorf("--ttl %q: use hours or days, such as 24h or 7d", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("--ttl %q: use hours or days, such as 24h or 7d", s)
		}
	}
	if d < telemetryViewMinTTL || d > telemetryViewMaxTTL {
		return 0, fmt.Errorf("--ttl %s: a view token lasts between 5 minutes and 30 days", s)
	}
	return d, nil
}

// telemetryViewScope maps the person's choice to the server's scope.
func telemetryViewScope(group bool) string {
	if group {
		return "group"
	}
	return "install"
}

func newTelemetryViewTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "view-token",
		Short: "Make, list or revoke tokens that show your own usage telemetry in a browser",
		Long: "See your own usage telemetry on the telemetry server's web page, from any browser.\n" +
			"`view-token create` makes a read-only token for this machine (--group: for the\n" +
			"machines linked with this one when it is made, while this one stays linked) and\n" +
			"prints the page to open; --open opens it. The token expires (--ttl, default 7d,\n" +
			"at most 30d) and cannot send, change or delete anything; anyone who has it sees\n" +
			"what it shows until it ends. `view-token ls`\n" +
			"lists this machine's tokens; `view-token revoke <id>` or `--all` ends them.\n" +
			"`telemetry reset-id` and `telemetry delete` end them too. In the dashboard:\n" +
			"Settings, Account, Usage telemetry, Open my telemetry.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			st, err := telemetryViewList(cmd.Context(), cfg)
			return printTelemetryViewTokens(cmd.OutOrStdout(), st, err)
		},
	}
	var group, open bool
	var ttl string
	create := &cobra.Command{
		Use:   "create",
		Short: "Make a view token and print the page that shows your telemetry",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, err := parseTelemetryViewTTL(ttl)
			if err != nil {
				return err
			}
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			m, err := telemetryViewCreate(cmd.Context(), cfg, telemetryViewScope(group), d)
			if errors.Is(err, errTelemetryViewUnavailable) {
				fmt.Fprintln(cmd.OutOrStdout(), m.Reason)
				return nil
			}
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			what := "this machine"
			if m.Info.Scope == "group" {
				what = "the machines linked with this one"
			}
			fmt.Fprintf(out, "View token for %s (id %s), valid until %s:\n\n  %s\n\n", what, m.Info.ID, m.Info.ExpiresAt.Local().Format("2006-01-02 15:04"), m.Token)
			fmt.Fprintf(out, "Open %s and paste it, or open this link (the token is in the part after #,\nwhich your browser does not send to the server):\n\n  %s\n\n", m.WebURL, m.OpenURL)
			fmt.Fprintf(out, "Anyone with the token can see this telemetry until it expires. End it with:\n  observer telemetry view-token revoke %s\n", m.Info.ID)
			if open {
				openBrowser(m.OpenURL)
			}
			return nil
		},
	}
	create.Flags().BoolVar(&group, "group", false, "show the machines linked with this one, not just this machine")
	create.Flags().StringVar(&ttl, "ttl", "7d", "how long the token works (such as 24h or 7d; at most 30d)")
	create.Flags().BoolVar(&open, "open", false, "open the page in your browser")
	cmd.AddCommand(create)

	var asJSON bool
	ls := &cobra.Command{
		Use:   "ls",
		Short: "List this machine's view tokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			st, err := telemetryViewList(cmd.Context(), cfg)
			if asJSON && err == nil {
				b, _ := json.MarshalIndent(st, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			return printTelemetryViewTokens(cmd.OutOrStdout(), st, err)
		},
	}
	ls.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.AddCommand(ls)

	var all bool
	revoke := &cobra.Command{
		Use:   "revoke [<id>]",
		Short: "End a view token (by the id `view-token ls` shows), or every one with --all",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := ""
			if len(args) == 1 {
				id = strings.TrimSpace(args[0])
			}
			if (id == "") == !all {
				return fmt.Errorf("name one token id, or use --all")
			}
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			st, n, err := telemetryViewRevoke(cmd.Context(), cfg, id)
			if errors.Is(err, errTelemetryViewUnavailable) {
				fmt.Fprintln(cmd.OutOrStdout(), st.Reason)
				return nil
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Revoked %d view token(s). A browser signed in with one now sees nothing.\n", n)
			return printTelemetryViewTokens(cmd.OutOrStdout(), st, nil)
		},
	}
	revoke.Flags().BoolVar(&all, "all", false, "revoke every live view token of this machine")
	cmd.AddCommand(revoke)
	return cmd
}

// printTelemetryViewTokens writes the tokens as a table. An
// errTelemetryViewUnavailable is shown as its reason and is not a failure.
func printTelemetryViewTokens(out io.Writer, st telemetryViewState, err error) error {
	if errors.Is(err, errTelemetryViewUnavailable) {
		fmt.Fprintln(out, st.Reason)
		return nil
	}
	if err != nil {
		return err
	}
	if len(st.Tokens) == 0 {
		fmt.Fprintf(out, "No view tokens. `observer telemetry view-token create` makes one for %s.\n", st.WebURL)
		return nil
	}
	fmt.Fprintf(out, "Web page: %s\n\n", st.WebURL)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSHOWS\tSTATUS\tMADE\tEXPIRES\tLAST USED")
	for _, t := range st.Tokens {
		shows := "this machine"
		if t.Scope == "group" {
			shows = "linked machines"
		}
		used := "-"
		if t.LastUsedAt != nil {
			used = t.LastUsedAt.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, shows, t.Status,
			t.CreatedAt.Local().Format("2006-01-02 15:04"), t.ExpiresAt.Local().Format("2006-01-02 15:04"), used)
	}
	return tw.Flush()
}
