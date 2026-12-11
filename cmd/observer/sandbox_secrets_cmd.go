//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// `observer sandbox secrets ls|show|set|rm`: the connected SandHold node's
// org secrets (SandHold decision 2026-12-02), over the shared client in
// internal/sandboxremote/sandhold. A secret is added with the hosts it is
// for: a sandbox sees a placeholder and the real value goes only to those
// hosts, which join its allow list (and the network of every profile that
// links it). A plain secret, whose value the sandbox reads, is an explicit
// --plain. The value is read from standard input or a hidden prompt, never
// from the command line, goes straight to the node and is not kept: not in
// the node DB, not in a log, not in any output (SANDHOLD-PROF-2). The node
// lets org admins set and delete secrets (an API key is never admin); set
// and rm are the person's call (guard rule R-165), ls and show only read.

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxSecretsCmd)
}

func newSandboxSecretsCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "secrets",
		Short: "List, show, set and delete the SandHold org's secrets (each bound to the hosts it is for)",
		// No alias: the guard's rows (R-165) name "sandbox secrets <verb>".
		Long: "An org secret is a value a sandbox uses by name without seeing it: added with the hosts\n" +
			"it is for, the sandbox sees a placeholder and the node puts the real value in only on\n" +
			"requests to those hosts, which join the sandbox's allow list. A profile links secrets by\n" +
			"name, and its network is its own hosts plus its secrets' ('observer sandbox profiles show').\n" +
			"Setting and deleting secrets is for org admins; values are never shown.",
	}
	cmd.PersistentFlags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	conn := func(verb string) (sandholdCLIConn, error) { return sandholdCLIConnect(cfgPath, "secrets "+verb) }
	cmd.AddCommand(newSecretsLsCmd(conn), newSecretsShowCmd(conn), newSecretsSetCmd(conn), newSecretsRmCmd(conn))
	return cmd
}

func newSecretsLsCmd(conn sandholdConnFunc) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List the org's secrets: hosts and whether each is bound (never a value)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := conn("ls")
			if err != nil {
				return err
			}
			list, err := c.api.ListSecrets(cmd.Context())
			if err != nil {
				return c.fail("secrets ls", err)
			}
			out := c.out(cmd)
			if asJSON {
				return profilesJSON(out, list)
			}
			if len(list) == 0 {
				_, _ = fmt.Fprintln(out, "No secrets yet. An org admin adds one with: observer sandbox secrets set NAME --host api.example.com")
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tHOSTS\tUPDATED")
			for _, s := range list {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, s.HostsWords(), secretUpdatedSaid(s))
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// secretUpdatedSaid is when and by whom a secret was last set, as the node
// says it (an older node may send neither).
func secretUpdatedSaid(s sandhold.Secret) string {
	if s.UpdatedAt.IsZero() {
		return "-"
	}
	when := s.UpdatedAt.Local().Format("2006-01-02 15:04")
	if s.UpdatedBy == "" {
		return when
	}
	return when + " by " + s.UpdatedBy
}

func newSecretsShowCmd(conn sandholdConnFunc) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "show <NAME>",
		Short: "Show one secret's hosts and whether it is bound (never its value)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := conn("show")
			if err != nil {
				return err
			}
			s, err := c.api.GetSecret(cmd.Context(), args[0])
			if err != nil {
				return c.fail("secrets show", err)
			}
			out := c.out(cmd)
			if asJSON {
				return profilesJSON(out, s)
			}
			_, _ = fmt.Fprintf(out, "%s\n  %s\n  Updated %s\n", s.Name, s.HostsWords(), secretUpdatedSaid(s))
			if !s.Bound {
				_, _ = fmt.Fprintf(out, "  Warning: %s. Bind it with: observer sandbox secrets set %s --host <host>\n", sandhold.PlainSecretWarning, s.Name)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// secretValueMax bounds a value read from standard input.
const secretValueMax = 1 << 20

// secretValueMin is the shortest value set takes (the CLI and the route):
// a shorter one could not be told apart in a node's answer, so it could not
// be kept out of what is printed or answered (sandboxremote.Redact skips
// one).
const secretValueMin = 4

// secretValueTooShort is the refusal of a value under secretValueMin.
const secretValueTooShort = "the value is under 4 bytes: one that short could not be kept out of what the node answers, so it is not sent" //nolint:gosec // G101: an operator sentence, not a credential

// secretReadValue reads a secret's value: from a hidden prompt when in is
// a terminal, else the whole of in (at most secretValueMax, a trailing
// newline dropped). The prompt goes to out (standard error), never the
// value. A test swaps it.
var secretReadValue = func(in io.Reader, out io.Writer, name string) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // G115: a descriptor number
		_, _ = fmt.Fprintf(out, "Value for %s (not shown): ", name)
		b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // G115: a descriptor number
		_, _ = fmt.Fprintln(out)
		return string(b), err
	}
	b, err := io.ReadAll(bufio.NewReader(io.LimitReader(in, secretValueMax+1)))
	if err != nil {
		return "", err
	}
	if len(b) > secretValueMax {
		clear(b)
		return "", fmt.Errorf("the value is over %d bytes", secretValueMax)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// sandholdSecretSetCheck checks a set before anything is read or sent:
// `observer sandbox secrets set` and the dashboard's Set secret form share
// it. A bad name is never echoed: a value pasted in the name's place would
// be.
func sandholdSecretSetCheck(name string, hosts []string, plain bool) error {
	switch {
	case !sandhold.ValidSecretName(name):
		return sandhold.ErrSecretName
	case plain && len(hosts) > 0:
		return errors.New("a secret is either bound to hosts (--host) or plain (--plain), not both")
	case !plain && len(hosts) == 0:
		return fmt.Errorf("say which hosts %s is for: --host api.example.com (or --plain, only if code in the sandbox must read the real value)", name)
	}
	return nil
}

func newSecretsSetCmd(conn sandholdConnFunc) *cobra.Command {
	var (
		hosts []string
		plain bool
	)
	cmd := &cobra.Command{
		Use:   "set <NAME> (--host <host>... | --plain)",
		Short: "Add or replace an org secret (org admins); the value comes from standard input or a hidden prompt",
		Long: "The value is read from standard input (printf %s \"$VALUE\" | observer sandbox secrets set NAME --host api.example.com)\n" +
			"or a hidden prompt; never from the command line. A secret bound to hosts is a placeholder in the sandbox, its\n" +
			"real value put in only on requests to those hosts, which join the sandbox's allow list. --plain gives the\n" +
			"sandbox the real value (any code in it can read it). Changing the hosts takes the value again.",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				// The extra words are not echoed: one of them may be the value.
				return errors.New("one name, then the options; the value is never an argument: printf %s \"$VALUE\" | observer sandbox secrets set NAME --host api.example.com")
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := sandholdSecretSetCheck(name, hosts, plain); err != nil {
				return err
			}
			c, err := conn("set")
			if err != nil {
				return err
			}
			v, err := secretReadValue(cmd.InOrStdin(), cmd.ErrOrStderr(), name)
			if err != nil {
				return fmt.Errorf("sandbox secrets set: reading the value: %w", err)
			}
			if v == "" {
				return errors.New("the value is empty: pipe it in or type it at the prompt")
			}
			if len(v) < secretValueMin {
				return errors.New(secretValueTooShort)
			}
			s, err := c.api.PutSecret(cmd.Context(), name, v, hosts, plain)
			if err != nil {
				return errors.New(strings.ReplaceAll(c.fail("secrets set", err).Error(), v, "[redacted]"))
			}
			out := sandholdRedactWriter{w: c.out(cmd), secrets: []string{v}}
			_, _ = fmt.Fprintf(out, "Saved secret %s\n  %s\n", s.Name, s.HostsWords())
			if s.Warning != "" {
				_, _ = fmt.Fprintf(out, "  Warning: %s\n", s.Warning)
			}
			_, _ = fmt.Fprintf(out, "Link it to a profile: observer sandbox profiles edit <profile> --secret %s\n", s.Name)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "a host the secret is for, such as api.example.com or *.example.com (repeatable)")
	cmd.Flags().BoolVar(&plain, "plain", false, "no network needed: the sandbox gets the real value in its environment")
	return cmd
}

func newSecretsRmCmd(conn sandholdConnFunc) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "rm <NAME>",
		Short: "Delete an org secret (org admins); asks first unless --yes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !sandhold.ValidSecretName(name) {
				return sandhold.ErrSecretName
			}
			if proceed, err := sandholdRmConfirm(cmd, "secrets", "secret", name, "Profiles that link it refuse to start until it is set again or unlinked.", yes); !proceed || err != nil {
				return err
			}
			c, err := conn("rm")
			if err != nil {
				return err
			}
			if err := c.api.DeleteSecret(cmd.Context(), name); err != nil {
				return c.fail("secrets rm", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted secret %s\n", name)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "delete without asking")
	return cmd
}
