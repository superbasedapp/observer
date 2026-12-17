//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// telemetry_link.go: linking a person's machines (Rahul, 2026-12-03: "link
// all machines together to see on different devices and compare. To link,
// users should be able to copy and paste the unique key that gets generated
// by the observer").
//
// A link code (sbl-XXXXX-XXXXX-XXXXX-XXXXX, 100 random bits, made by the
// telemetry server, kept there only as a hash) lets another machine join this
// one's group and lets a browser see the group's content-free usage counts on
// the server's /machines page. It is never a credential: every call still
// carries this machine's own telemetry token and device-key proof, and the
// code cannot send, change consent or delete anything. Any linked machine can
// make a new code (the old one stops working), remove another machine, or
// leave. The code is kept locally (0600, next to the store) so the dashboard
// can show it again; it is dropped once the server says it was replaced.
//
// The network half lives in telemetry_link_cloud.go (the cloud telemetry
// lane); a build without cloud.intelligence gets telemetry_link_omit.go.

// telemetryLinkCodeFile holds this machine's copy of its group's link code.
const telemetryLinkCodeFile = "telemetry_link_code"

// telemetryLinkMachine is one linked machine and its last-N-days summary,
// as the dashboard and `observer telemetry link` show it.
type telemetryLinkMachine struct {
	InstallID     string    `json:"install_id"`
	This          bool      `json:"this"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	ClientVersion string    `json:"client_version"`
	LastSeen      time.Time `json:"last_seen"`
	ActiveDays    int64     `json:"active_days"`
	Sessions      int64     `json:"sessions"`
	SessionHours  float64   `json:"session_hours"`
	Tokens        int64     `json:"tokens"`
	ToolCalls     int64     `json:"tool_calls"`
	PromptCycles  int64     `json:"prompt_cycles"`
	Errors        int64     `json:"errors"`
}

// telemetryLinkView is the state of linking on this machine.
type telemetryLinkView struct {
	// Supported is false when linking cannot be used here; Reason says why
	// in words a person can act on.
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
	Linked    bool   `json:"linked"`
	Self      string `json:"self,omitempty"`
	Days      int    `json:"days,omitempty"`
	// Code is this machine's copy of the group's current link code ("" when
	// it has none, or the group's code was replaced on another machine).
	Code     string                 `json:"code,omitempty"`
	Machines []telemetryLinkMachine `json:"machines"`
	// WebURL is the server's page for linked machines; WebURLWithCode
	// opens it with the code in the fragment (never sent to the server).
	WebURL         string `json:"web_url,omitempty"`
	WebURLWithCode string `json:"web_url_with_code,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
}

// errTelemetryLinkUnavailable wraps every "linking cannot be used here"
// refusal, so callers can show the reason rather than a failure.
var errTelemetryLinkUnavailable = errors.New("linking is not available")

// telemetryLinkPrecheck says why linking cannot be used with cfg, or "".
// It makes no network call.
func telemetryLinkPrecheck(cfg config.Config) string {
	switch {
	case telemetryLoadToken(cfg) != "":
		return "This machine sends usage telemetry to a self-hosted telemetry server it was registered with, which keeps its own records. Linking machines is part of the default telemetry service."
	case !telemetryShouldStart(cfg):
		return "Turn usage telemetry on to link this machine with your others."
	}
	return ""
}

// normalizeTelemetryLinkCode canonicalizes a pasted code the way the server
// does (case, spaces, dashes, the Crockford look-alikes O, I and L) and
// reports whether it has the code's shape.
func normalizeTelemetryLinkCode(raw string) (string, bool) {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "SBL")
	var body []byte
	for _, r := range s {
		switch {
		case r == '-' || r == ' ':
			continue
		case r == 'O':
			body = append(body, '0')
		case r == 'I' || r == 'L':
			body = append(body, '1')
		case r < 128 && strings.IndexByte(alphabet, byte(r)) >= 0:
			body = append(body, byte(r))
		default:
			return "", false
		}
	}
	if len(body) != 20 {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString("sbl-")
	for i, c := range body {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(c)
	}
	return sb.String(), true
}

// telemetryLinkCodeHint is the server's short fingerprint of a code.
func telemetryLinkCodeHint(code string) string {
	sum := sha256.Sum256([]byte("sbo-link.v1\n" + code))
	return hex.EncodeToString(sum[:])[:8]
}

func telemetryLinkCodePath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Observer.DBPath), telemetryLinkCodeFile)
}

func readTelemetryLinkCode(cfg config.Config) string {
	b, err := os.ReadFile(telemetryLinkCodePath(cfg))
	if err != nil {
		return ""
	}
	code, ok := normalizeTelemetryLinkCode(string(b))
	if !ok {
		return ""
	}
	return code
}

func writeTelemetryLinkCode(cfg config.Config, code string) error {
	p := telemetryLinkCodePath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(code+"\n"), 0o600)
}

func removeTelemetryLinkCode(cfg config.Config) { _ = os.Remove(telemetryLinkCodePath(cfg)) }

// telemetryLinkWebURL is the server's linked-machines page. It is shown only
// once the server says it serves linking (telemetryLinkLane), so copy never
// points at a page the server does not have (node e2e F5).
func telemetryLinkWebURL(cfg config.Config, path string) string {
	if path == "" {
		path = "/machines"
	}
	return strings.TrimRight(cfg.Telemetry.EffectiveEndpoint(), "/") + path
}

func newTelemetryLinkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "link",
		Short: "Link this machine with your other machines, where the telemetry server offers it",
		Long: "Link your machines so they show together, in Observer and, where the telemetry\n" +
			"server has one, on its web page. It works only where the telemetry server offers\n" +
			"linking; with no subcommand it says whether it does.\n" +
			"`link new` makes a link code on one machine; `link join <code>` on each other\n" +
			"machine adds it. Anyone who has the code can see your machines' content-free\n" +
			"usage counts in a browser and join from a machine of their own. A machine that\n" +
			"joins is linked like this one: it can replace the code, remove machines and\n" +
			"make a group view token, so share the code only with people who may see your\n" +
			"usage. `link new` again replaces the code (the old one stops working), `link\n" +
			"remove <install id>` takes another machine out (the server may replace the code\n" +
			"too), `link leave` unlinks this one.\n" +
			"With no subcommand it shows the linked machines. Needs usage telemetry on.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			v, err := telemetryLinkStatus(cmd.Context(), cfg)
			return printTelemetryLink(cmd.OutOrStdout(), v, err)
		},
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "new",
		Short: "Make a link code for this machine's group (replaces any earlier code)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			v, err := telemetryLinkNew(cmd.Context(), cfg)
			if err != nil {
				return printTelemetryLink(cmd.OutOrStdout(), v, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Link code: %s\n\nOn your other machines run:  observer telemetry link join %s\n(or paste it in the dashboard: Settings, Account, Usage telemetry). See them together at %s\nAny earlier code no longer works.\n\n", v.Code, v.Code, v.WebURL)
			return printTelemetryLink(cmd.OutOrStdout(), v, nil)
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "join <code>",
		Short: "Link this machine using a code from one of your other machines",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			v, err := telemetryLinkJoin(cmd.Context(), cfg, args[0])
			if err != nil {
				return printTelemetryLink(cmd.OutOrStdout(), v, err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "This machine is linked.")
			return printTelemetryLink(cmd.OutOrStdout(), v, nil)
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "leave",
		Short: "Unlink this machine from your other machines",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			if _, err := telemetryLinkLeave(cmd.Context(), cfg); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "This machine is no longer linked. Its own usage telemetry is unchanged.")
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "remove <install-id>",
		Short: "Take another machine out of this machine's group",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadTelemetryConfig()
			if err != nil {
				return err
			}
			before := readTelemetryLinkCode(cfg)
			v, err := telemetryLinkRemove(cmd.Context(), cfg, strings.TrimSpace(args[0]))
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), telemetryLinkRemovedLine(args[0], before, v.Code))
			return printTelemetryLink(cmd.OutOrStdout(), v, nil)
		},
	})
	return cmd
}

// telemetryLinkRemovedLine is what `link remove` prints. A server that
// replaces the code with a removal (cloud.superbased.app since v1.49.2) sends
// the new one, so the removed machine cannot come back with the code it
// held; a server that does not keeps the old code, and the line says how to
// replace it.
func telemetryLinkRemovedLine(installID, before, after string) string {
	if after != "" && after != before {
		return fmt.Sprintf("Removed %s. The link code was replaced, so the old one no longer works; your other machines stay linked.", installID)
	}
	return fmt.Sprintf("Removed %s. If it joined with a code you did not mean to share, run `observer telemetry link new` to replace the code.", installID)
}

// printTelemetryLink writes the linked machines as a table. An
// errTelemetryLinkUnavailable is shown as its reason and is not a failure.
func printTelemetryLink(out io.Writer, v telemetryLinkView, err error) error {
	if errors.Is(err, errTelemetryLinkUnavailable) {
		fmt.Fprintln(out, v.Reason)
		return nil
	}
	if err != nil {
		return err
	}
	if !v.Linked {
		fmt.Fprintln(out, "This machine is not linked. `observer telemetry link new` makes a link code; `observer telemetry link join <code>` uses one from your other machine.")
		return nil
	}
	if v.Code != "" {
		fmt.Fprintf(out, "Link code: %s\n", v.Code)
	} else {
		fmt.Fprintln(out, "Link code: not on this machine (it was made or replaced elsewhere); `observer telemetry link new` makes a new one.")
	}
	fmt.Fprintf(out, "Web page:  %s\n\nLast %d days:\n", v.WebURL, v.Days)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "MACHINE\tSYSTEM\tLAST SEEN\tACTIVE DAYS\tSESSIONS\tPROMPTS\tTOOL CALLS\tTOKENS")
	for _, m := range v.Machines {
		id := m.InstallID
		if m.This {
			id += " (this)"
		}
		sys := strings.Trim(m.OS+"/"+m.Arch, "/")
		if sys == "" {
			sys = "-"
		}
		seen := "-"
		if !m.LastSeen.IsZero() {
			seen = m.LastSeen.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n", id, sys, seen, m.ActiveDays, m.Sessions, m.PromptCycles, m.ToolCalls, m.Tokens)
	}
	return tw.Flush()
}

// telemetryLinkStatusCtx bounds a link call made for a page or a command.
func telemetryLinkStatusCtx(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, 20*time.Second)
}

// telemetryTierChoices are the rungs a person can pick on the dashboard, in
// ladder order. "enrichment" is reserved and today sends what baseline sends.
var telemetryTierChoices = []string{contract.TierOff, contract.TierBaseline, contract.TierEnrichment, contract.TierDeep}
