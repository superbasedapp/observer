//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_cmd.go is `observer sandbox whoami|targets`: read-only
// questions to the SandHold node this machine is connected to, over the
// row's own credential (SANDHOLD_API_KEY with SANDHOLD_URL when both are
// set, else the saved sign-in). Neither changes anything at the node.
// targets also refreshes the saved offers (connection.json), so the probe
// and the New Terminal tier picker follow a node whose targets changed;
// it does so only for the saved sign-in, never for a CI key.

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxWhoamiCmd, newSandboxTargetsCmd)
}

// sandholdAPIFor is the node's API for the row's credential.
func sandholdAPIFor(observerDir string) (*sandhold.Client, sandboxremote.Credential, error) {
	cred, err := sandholdHostedCredential(observerDir)
	if err != nil {
		return nil, sandboxremote.Credential{}, err
	}
	// An org connection's source is wrapped so a caller can scrub the
	// tokens its calls carried (sandholdCredCallSecrets).
	cred, _ = sandholdWrapMinted(cred)
	b, err := sandholdNewBox(cred, cred.Endpoint)
	if err != nil {
		// The credential comes back with the error, so a caller can take
		// its secrets out of the text (sandholdOpenRedact).
		return nil, cred, err
	}
	return b.API(), cred, nil
}

// sandholdCredCallSecrets is what an answer of calls made with cred is
// scrubbed of, read after the calls: the key, or the tokens an org
// connection's calls carried (sandholdAPIFor wraps its source).
func sandholdCredCallSecrets(cred sandboxremote.Credential) []string {
	used, _ := cred.Minted.(*sandholdUsedTokens)
	return sandholdCallSecrets(cred, used)
}

func newSandboxWhoamiCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show who the connected SandHold node says this machine signs in as",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox whoami: %w", err)
			}
			return runSandholdWhoami(cmd.Context(), cmd.OutOrStdout(), deps)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	return cmd
}

// runSandholdWhoami is `observer sandbox whoami`.
func runSandholdWhoami(ctx context.Context, w io.Writer, deps sandholdDeps) error {
	api, cred, err := sandholdAPIFor(deps.observerDir)
	if err != nil {
		return fmt.Errorf("sandbox whoami: %w", err)
	}
	who, err := api.Whoami(ctx)
	if err != nil {
		// Redacted of the tokens an org connection's call carried too, read
		// after the call (round 5, item 2), as targets' error is.
		return fmt.Errorf("sandbox whoami: %s", sandboxremote.Redact(err.Error(), sandholdCredCallSecrets(cred)))
	}
	out := sandhold.PlainWriter(w)
	_, _ = fmt.Fprintf(out, "Node:    %s\n", cred.Endpoint)
	if cred.Source == sandboxremote.SourceMinted {
		_, _ = fmt.Fprintln(out, "Access:  a short-lived token from your organization's Agent Access (this machine keeps no SandHold key)")
	} else {
		_, _ = fmt.Fprintf(out, "Key:     %s\n", sandholdKeyFrom(cred))
	}
	if who.Account == sandhold.AccountSelf {
		_, _ = fmt.Fprintf(out, "Person:  %s\n", firstNonEmpty(who.Name, who.Email, who.User))
	} else {
		_, _ = fmt.Fprintf(out, "User:    %s\n", who.User)
		_, _ = fmt.Fprintf(out, "Org:     %s\n", firstNonEmpty(who.OrgName, who.Org))
	}
	if who.KeyID != "" {
		_, _ = fmt.Fprintf(out, "Key id:  %s\n", who.KeyID)
	}
	if who.Admin {
		_, _ = fmt.Fprintln(out, "Admin:   yes (a node admin)")
	}
	return nil
}

// sandholdKeyFrom says where the key came from.
func sandholdKeyFrom(cred sandboxremote.Credential) string {
	if cred.Source == sandboxremote.SourceEnv {
		return sandhold.EnvKey + " (it wins over a saved sign-in)"
	}
	return "this machine's sign-in (the keychain)"
}

func newSandboxTargetsCmd() *cobra.Command {
	var (
		cfgPath string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "targets",
		Short: "List the connected SandHold node's targets and the isolation tiers it offers this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox targets: %w", err)
			}
			return runSandholdTargets(cmd.Context(), cmd.OutOrStdout(), deps, asJSON)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the targets and offers as JSON")
	return cmd
}

// runSandholdTargets is `observer sandbox targets`.
func runSandholdTargets(ctx context.Context, w io.Writer, deps sandholdDeps, asJSON bool) error {
	api, cred, err := sandholdAPIFor(deps.observerDir)
	if err != nil {
		return fmt.Errorf("sandbox targets: %w", err)
	}
	targets, limits, err := api.TargetsAndLimits(ctx)
	secrets := sandholdCredCallSecrets(cred)
	if err != nil {
		return fmt.Errorf("sandbox targets: %s", sandboxremote.Redact(err.Error(), secrets))
	}
	offers := sandhold.OffersWithin(targets, limits)
	// The record's offers are refreshed in one hold of the hosted state
	// lock (sandholdUpdateConnection), so a Disconnect in between is not
	// undone (round 3, N-e).
	refreshed := false
	if cred.Source != sandboxremote.SourceEnv {
		refreshed = sandholdUpdateConnection(deps.observerDir, cred.Endpoint, func(conn *sandhold.Connection) {
			conn.Offers, conn.Starter, conn.TargetsError = offers, limits, ""
			sandholdScrubRecord(conn, secrets)
		})
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Node    string            `json:"node"`
			Targets []sandhold.Target `json:"targets"`
			Offers  []sandhold.Offer  `json:"offers"`
		}{cred.Endpoint, targets, offers})
	}
	out := sandhold.PlainWriter(w)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TARGET\tTIER\tSTATE\tISOLATION\tALLOW-LIST")
	for _, t := range targets {
		id, allow := t.ID, "no"
		if t.Default {
			id += " (default)"
		}
		if t.Capabilities.EgressAllowlist {
			allow = "enforced"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", id, sandhold.TierTitle(t.Tier), t.State, t.Capabilities.Isolation, allow)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintln(out, "\nOffered to this machine:")
	if len(offers) == 0 {
		_, _ = fmt.Fprintln(out, "  none (no active target this key may use)")
	}
	for _, o := range offers {
		_, _ = fmt.Fprintf(out, "  %s\n", o.Line())
	}
	if refreshed {
		_, _ = fmt.Fprintln(out, "\nThe saved offers are updated; the New Terminal tier picker follows them.")
	}
	return nil
}
