//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox_cmd.go is `observer apps sandbox`, the CLI face of the SDK
// sandbox facility (sdk_sandbox.go), with the dashboard's App sandbox
// tokens card as its twin:
//
//	observer apps sandbox status                  the facility, the backend, the limits
//	observer apps sandbox token mint <name>       mint an app token (shown once)
//	observer apps sandbox token list              the apps (never a token)
//	observer apps sandbox token revoke <app-id>   revoke a token
//	observer apps sandbox token consent <app-id>  agree again (another node)
//	observer apps sandbox runs [--app <id>]       the boxes apps made
//
// Mint, revoke and consent are a person's verbs: guard rule R-165 refuses
// them from an AI agent. None of them calls a sandbox node; a revoke
// deletes the app's open boxes through the running daemon (the next app
// request, or at once when the daemon revoked it).

// sdkCmdNow is the CLI's clock (a variable for tests).
var sdkCmdNow = time.Now

// sdkCmdDir resolves the observer dir (a variable for tests).
var sdkCmdDir = hostedObserverDir

// newAppsSandboxCmd is `observer apps sandbox`.
func newAppsSandboxCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Sandboxes for the AI apps you build (beta): app tokens and runs",
		Long: "An AI app you build with a superbased SDK can run code in a short-lived sandbox\n" +
			"box through this machine, with an app token a person mints here. Off by default:\n" +
			"turn on the apps.sandbox component and a sandbox backend that can hold app boxes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	token := &cobra.Command{
		Use:   "token",
		Short: "Mint, list, revoke and re-consent app tokens",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	token.AddCommand(newSDKTokenMintCmd(), newSDKTokenListCmd(), newSDKTokenRevokeCmd(), newSDKTokenConsentCmd())
	cmd.AddCommand(newSDKSandboxStatusCmd(), token, newSDKSandboxRunsCmd())
	return cmd
}

// sdkCmdConfig loads the config and refuses while the facility is off.
func sdkCmdConfig(configPath string) (config.Config, error) {
	cfg, on := sdkSandboxCmdLoad(configPath)
	if !on {
		return cfg, errors.New(sdksandbox.Off().Message)
	}
	return cfg, nil
}

// sdkConfirm asks a yes-or-no question whose default is no, unless yes.
func sdkConfirm(cmd *cobra.Command, yes bool, question string) (bool, error) {
	if yes {
		return true, nil
	}
	if !appsInteractive(cmd) {
		return false, errors.New("not a terminal: read the text above and pass --yes to agree")
	}
	// The question goes to stderr: stdout carries only the token.
	fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N] ", question)
	line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && line == "" {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

func newSDKTokenMintCmd() *cobra.Command {
	var configPath string
	var profiles []string
	var yes, asJSON bool
	c := &cobra.Command{
		Use:   "mint <name>",
		Short: "Mint an app token (shown once; only its hash is kept)",
		Long: "Mint an app token for one AI app. The token is printed once: give it to the app as\n" +
			sdkapptoken.EnvName + ". You agree here that the app's files and code leave this\n" +
			"machine for the sandbox node; --profile limits which profiles its boxes may use\n" +
			"(default: the node's default profile only).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := sdkCmdConfig(configPath)
			if err != nil {
				return err
			}
			t, ref := sdkResolve(cfg)
			if ref != nil {
				return errors.New(ref.Message)
			}
			name := strings.TrimSpace(args[0])
			if err := sdkapptoken.CheckName(name); err != nil {
				return err
			}
			if _, err := sdkapptoken.CheckProfiles(profiles); err != nil {
				return err
			}
			out := cmd.ErrOrStderr()
			fmt.Fprintln(out, sdkConsentText(name, t))
			ok, err := sdkConfirm(cmd, yes, "Agree and mint the token?")
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing minted")
			}
			dir, err := sdkCmdDir()
			if err != nil {
				return err
			}
			tok, app, err := sdkMint(dir, sdkapptoken.MintRequest{Name: name, Profiles: profiles, By: sdkapptoken.MintedByCLI}, &t, sdkCmdNow())
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"app_id": app.ID, "name": app.Name, "token": tok, "env": sdkapptoken.EnvName})
			}
			fmt.Fprintf(out, "Minted %s for %q. Copy the token now: it is shown once.\n", app.ID, app.Name)
			fmt.Fprintln(cmd.OutOrStdout(), tok)
			fmt.Fprintf(out, "Give it to the app as %s; revoke it with `observer apps sandbox token revoke %s`.\n", sdkapptoken.EnvName, app.ID)
			return nil
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	c.Flags().StringArrayVar(&profiles, "profile", nil, "A profile the app's boxes may use (repeat; \"(default)\" is the node's default)")
	c.Flags().BoolVar(&yes, "yes", false, "Agree without the question (you read the text above)")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the app id and the token as JSON on stdout")
	return c
}

func newSDKTokenListCmd() *cobra.Command {
	var configPath string
	var asJSON bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List the app tokens (never a token or its hash)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _ := sdkSandboxCmdLoad(configPath)
			dir, err := sdkCmdDir()
			if err != nil {
				return err
			}
			f, err := sdkReadApps(dir)
			if err != nil {
				return err
			}
			t, ref := sdkResolve(cfg)
			views := sdkAppViews(f, t, ref == nil, sdkCmdNow())
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"apps": views})
			}
			return printSDKApps(cmd.OutOrStdout(), views)
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	c.Flags().BoolVar(&asJSON, "json", false, "Print JSON")
	return c
}

// printSDKApps prints the apps as a table.
func printSDKApps(w io.Writer, views []sdkAppView) error {
	if len(views) == 0 {
		_, err := fmt.Fprintln(w, "No app tokens. Mint one with `observer apps sandbox token mint <name>`.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "APP\tNAME\tSTATUS\tPROFILES\tOPEN\tMIN TODAY\tCONSENT\tCREATED")
	for _, v := range views {
		consent := "ok"
		switch {
		case v.Status != string(sdkapptoken.StatusActive):
			consent = "-"
		case v.ConsentNeeded:
			consent = "needed"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", v.ID, v.Name, v.Status, strings.Join(v.Profiles, ","), v.OpenBoxes, v.BoxMinutesToday, consent, v.CreatedAt)
	}
	return tw.Flush()
}

func newSDKTokenRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <app-id>",
		Short: "Revoke an app token; the daemon deletes the app's open boxes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !sdkapptoken.ValidID(args[0]) {
				return fmt.Errorf("%q is not an app id (app_ and 16 hex digits; see `observer apps sandbox token list`)", args[0])
			}
			dir, err := sdkCmdDir()
			if err != nil {
				return err
			}
			if err := sdkRevoke(dir, args[0], sdkCmdNow()); err != nil {
				return errors.New(asRefusal(err).Message)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Revoked %s. Its token no longer works. The daemon deletes its open boxes at the next app request or when the dashboard lists the tokens, every box ends by its deadline anyway (a revoked app cannot extend it), and a box the daemon cannot reach is listed with the hosted leftovers.\n", args[0])
			return nil
		},
	}
}

func newSDKTokenConsentCmd() *cobra.Command {
	var configPath string
	var yes bool
	c := &cobra.Command{
		Use:   "consent <app-id>",
		Short: "Agree again that an app's files and code leave this machine (another node)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := sdkCmdConfig(configPath)
			if err != nil {
				return err
			}
			t, ref := sdkResolve(cfg)
			if ref != nil {
				return errors.New(ref.Message)
			}
			dir, err := sdkCmdDir()
			if err != nil {
				return err
			}
			f, err := sdkReadApps(dir)
			if err != nil {
				return err
			}
			a := f.find(args[0])
			if a == nil {
				return errors.New(errNoApp.Message)
			}
			fmt.Fprintln(cmd.ErrOrStderr(), sdkConsentText(a.Name, t))
			ok, err := sdkConfirm(cmd, yes, "Agree?")
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing recorded")
			}
			if err := sdkRecordConsent(dir, a.ID, t, sdkapptoken.MintedByCLI, sdkCmdNow()); err != nil {
				return errors.New(asRefusal(err).Message)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Recorded: %q may use boxes on %s.\n", a.Name, t.Endpoint)
			return nil
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	c.Flags().BoolVar(&yes, "yes", false, "Agree without the question (you read the text above)")
	return c
}

func newSDKSandboxRunsCmd() *cobra.Command {
	var appID string
	var asJSON bool
	c := &cobra.Command{
		Use:   "runs",
		Short: "The boxes AI apps made, newest first (the last 200)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := sdkCmdDir()
			if err != nil {
				return err
			}
			f, err := sdkReadApps(dir)
			if err != nil {
				return err
			}
			runs := sdkRunViews(f, appID)
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"runs": runs})
			}
			if len(runs) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No boxes yet.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "APP\tBOX\tBACKEND\tISOLATION\tNETWORK\tSTARTED\tENDED\tMIN\tRUNS\tLAST")
			for _, r := range runs {
				ended := r.EndReason
				if r.EndedAt.IsZero() {
					ended = "open"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", r.AppName, r.BoxID, r.Backend, r.Isolation, r.Network, sdkTime(r.CreatedAt), ended, r.Minutes, r.Execs, r.LastOutcome)
			}
			return tw.Flush()
		},
	}
	c.Flags().StringVar(&appID, "app", "", "Only this app's boxes")
	c.Flags().BoolVar(&asJSON, "json", false, "Print JSON")
	return c
}

func newSDKSandboxStatusCmd() *cobra.Command {
	var configPath string
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Whether app sandboxes are on, the backend and the limits",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, on := sdkSandboxCmdLoad(configPath)
			out := map[string]any{"on": on}
			if on {
				t, ref := sdkResolve(cfg)
				l := sdkLimitsFor(cfg)
				out["backend"], out["node"] = t.Backend, t.Endpoint
				if ref != nil {
					out["backend_problem"] = ref.Message
				}
				out["quota"] = l.quota
				out["lifetime_seconds"], out["max_lifetime_seconds"] = int(l.life.Step/time.Second), int(l.life.Max/time.Second)
				out["daily_box_minutes"] = l.daily
				if off := sdkSwitchedOff(cfg); off != nil {
					out["sandboxes_off"] = off.Message
				}
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
			}
			w := cmd.OutOrStdout()
			if !on {
				fmt.Fprintln(w, sdksandbox.Off().Message)
				return nil
			}
			if p, ok := out["sandboxes_off"].(string); ok {
				fmt.Fprintf(w, "On, but no box is made: %s\n", p)
			} else if p, ok := out["backend_problem"].(string); ok {
				fmt.Fprintf(w, "On, but no backend: %s\n", p)
			} else {
				fmt.Fprintf(w, "On: boxes are built on %s (%s).\n", out["backend"], out["node"])
			}
			l := sdkLimitsFor(cfg)
			fmt.Fprintf(w, "A box lives %s and can be extended up to %s. Each app: %d boxes at once, %d runs a minute, %d box-minutes a day.\n",
				l.life.Step, l.life.Max, l.quota.BoxesAtOnce, l.quota.RunsPerMinute, l.quota.BoxMinutesPerDay)
			return nil
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	c.Flags().BoolVar(&asJSON, "json", false, "Print JSON")
	return c
}
