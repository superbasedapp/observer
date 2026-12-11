package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/fsatomic"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// aigateway.go is `observer aigateway` (lane AIGW-D): setting up the
// organization's AI gateway from this machine after it is signed in to the
// organization. Every subcommand calls the org server's existing AI gateway
// admin routes (/api/org/ai-gateway/*) through internal/orgclient, the
// org.client egress lane, on the org server the enrolment record names.
//
// Those routes take an organization admin API token with the
// admin:aigateway permission (this machine's enrolment bearer is not
// accepted there). The token, like a provider key, is read from stdin, a
// file or an environment variable, or from this machine's keychain after
// `observer aigateway token set`; never from the command line. Neither ever
// reaches output or a log, and a minted gateway key is written to an
// owner-only file, never printed. The pure core is internal/aigwadmin.

// aigwFlags are the flags every subcommand shares.
type aigwFlags struct {
	configPath string
	tokenFile  string
	tokenStdin bool
	asJSON     bool
}

// aigwSession is one subcommand's resolved state: the org it talks to and
// the service over the org client.
type aigwSession struct {
	org orgclient.OrgTarget
	svc aigwadmin.Service
}

// aigwStdinUse is what a subcommand reads from stdin, so two readers can be
// refused before either reads.
type aigwStdinUse int

const (
	aigwStdinNone aigwStdinUse = iota
	aigwStdinSecret
)

func newAIGatewayCmd() *cobra.Command {
	f := &aigwFlags{}
	cmd := &cobra.Command{
		Use:   "aigateway",
		Short: "Set up your organization's AI gateway from this machine",
		Long: "Set up the AI gateway of the organization this machine is signed in to\n" +
			"(`observer org enroll` or `observer connect`): add the providers it forwards\n" +
			"to, mint gateway keys for your apps, set the model policy, and print the\n" +
			"settings an app needs.\n\n" +
			"The organization's AI gateway admin routes take an organization admin API\n" +
			"token carrying admin:aigateway. Create one in the organization's dashboard\n" +
			"(AI Gateway > Virtual keys > Admin API tokens), then run\n" +
			"`observer aigateway token set` and paste it; or set\n" +
			aigwadmin.TokenEnv + ", or pass --token-file or --token-stdin. Keys and tokens\n" +
			"are never read from the command line and never printed.\n\n" +
			"  observer aigateway status                     what the gateway has now\n" +
			"  observer aigateway providers                  the providers you can add\n" +
			"  observer aigateway setup --provider gemini --key-stdin\n" +
			"  observer aigateway upstreams list|add|disable\n" +
			"  observer aigateway keys mint --out <file>     a gateway key for an app\n" +
			"  observer aigateway policy show|set\n" +
			"  observer aigateway env --key-file <file>      the app's settings\n" +
			"  observer aigateway token set|clear|status     the admin token on this machine",
	}
	cmd.PersistentFlags().StringVar(&f.configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.PersistentFlags().StringVar(&f.tokenFile, "token-file", "", "Read the organization admin API token from this file (readable by you only)")
	cmd.PersistentFlags().BoolVar(&f.tokenStdin, "token-stdin", false, "Read the organization admin API token from stdin")
	cmd.AddCommand(
		newAIGWStatusCmd(f), newAIGWProvidersCmd(f), newAIGWSetupCmd(f),
		newAIGWUpstreamsCmd(f), newAIGWKeysCmd(f), newAIGWPolicyCmd(f),
		newAIGWEnvCmd(f), newAIGWTokenCmd(f),
	)
	return cmd
}

// openAIGW resolves the token and the signed-in org and returns a session.
// stdinUse names what else the subcommand reads from stdin.
func openAIGW(cmd *cobra.Command, f *aigwFlags, stdinUse aigwStdinUse) (aigwSession, func(), error) {
	if f.tokenStdin && stdinUse != aigwStdinNone {
		return aigwSession{}, func() {}, errors.New("--token-stdin and this subcommand's own stdin input cannot both read stdin: keep the token on this machine with `observer aigateway token set`, or pass it with --token-file or " + aigwadmin.TokenEnv)
	}
	cfg, database, cleanup, err := loadConfigAndDB(cmd.Context(), f.configPath)
	if err != nil {
		return aigwSession{}, func() {}, err
	}
	token, err := aigwResolveToken(cmd, f, cfg)
	if err != nil {
		cleanup()
		return aigwSession{}, func() {}, err
	}
	client := orgclient.New(cfg.OrgClient, store.New(database), nil, version, nil, nil)
	org, err := client.SignedInOrg(cmd.Context())
	if errors.Is(err, orgclient.ErrNotEnrolled) {
		cleanup()
		return aigwSession{}, func() {}, errors.New("this machine is not signed in to an organization: run `observer connect` or `observer org enroll` first")
	}
	if err != nil {
		cleanup()
		return aigwSession{}, func() {}, err
	}
	call := func(ctx context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
		rep, err := client.AIGatewayAdmin(ctx, token.Reveal(), method, path, body)
		return aigwadmin.Reply{Status: rep.Status, Body: rep.Body}, err
	}
	return aigwSession{org: org, svc: aigwadmin.Service{Call: call, Redactions: []string{token.Reveal()}}}, cleanup, nil
}

// aigwResolveToken builds the ladder's inputs in order and walks it. The
// keychain is opened only when no earlier source is present.
func aigwResolveToken(cmd *cobra.Command, f *aigwFlags, cfg config.Config) (aigwadmin.Token, error) {
	var inputs []aigwadmin.Input
	if f.tokenStdin {
		v, err := readSecretLine(cmd.InOrStdin(), "admin API token")
		if err != nil {
			return aigwadmin.Token{}, err
		}
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceStdin, Present: true, Value: v})
	}
	if f.tokenFile != "" {
		v, err := aigwReadOwnerOnlyFile(f.tokenFile, "admin API token")
		if err != nil {
			return aigwadmin.Token{}, err
		}
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceFile, Present: true, Value: v, Name: f.tokenFile})
	}
	if v, ok := os.LookupEnv(aigwadmin.TokenEnv); ok {
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceEnv, Present: true, Value: v, Name: aigwadmin.TokenEnv})
	}
	if len(inputs) == 0 {
		if v, err := aigwKeystore(cfg).Get(aigwadmin.KeystoreRecord); err == nil {
			inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceKeychain, Present: true, Value: v})
		}
	}
	return aigwadmin.ResolveToken(inputs)
}

// aigwKeystore opens the store `token set` writes (the OS keychain, or the
// hardened owner-only file store beside the node database).
func aigwKeystore(cfg config.Config) keystore.Store {
	return keystore.Open(aigwadmin.KeystoreService, filepath.Dir(cfg.Observer.DBPath), nil)
}

// aigwReadOwnerOnlyFile reads a credential file, refusing one another user
// could read: a credential in a world-readable file is already exposed.
func aigwReadOwnerOnlyFile(path, what string) (string, error) {
	fh, err := os.Open(path) //nolint:gosec // G304: the user names their own credential file.
	if err != nil {
		return "", fmt.Errorf("open the %s file: %w", what, err)
	}
	defer func() { _ = fh.Close() }()
	ok, err := fsatomic.FileIsOwnerOnly(fh)
	if err != nil {
		return "", fmt.Errorf("check the %s file: %w", what, err)
	}
	if !ok {
		return "", fmt.Errorf("the %s file %s can be read by other users; make it readable by you only (chmod 600) and try again; nothing was sent", what, path)
	}
	b, err := io.ReadAll(io.LimitReader(fh, 8<<10+1))
	if err != nil {
		return "", fmt.Errorf("read the %s file: %w", what, err)
	}
	return string(b), nil
}

// aigwMaxPolicyBytes bounds a model policy document read from a file or
// stdin (the org client refuses a larger request body anyway).
const aigwMaxPolicyBytes = 256 << 10

// aigwReadBounded reads at most aigwMaxPolicyBytes, refusing a longer input
// rather than sending a truncated document.
func aigwReadBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, aigwMaxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > aigwMaxPolicyBytes {
		return nil, fmt.Errorf("the policy document is larger than %d KiB", aigwMaxPolicyBytes>>10)
	}
	return b, nil
}

// aigwKeyFlags are the provider key sources of setup and upstreams add.
type aigwKeyFlags struct {
	stdin        bool
	file         string
	env          string
	perDeveloper bool
}

func (k *aigwKeyFlags) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&k.stdin, "key-stdin", false, "Read the provider's key from stdin (paste it, or pipe it in)")
	cmd.Flags().StringVar(&k.file, "key-file", "", "Read the provider's key from this file (readable by you only)")
	cmd.Flags().StringVar(&k.env, "key-env", "", "Read the provider's key from this environment variable (its name, not its value)")
	cmd.Flags().BoolVar(&k.perDeveloper, "per-developer", false, "Each member brings their own provider key; no organization key is sent")
}

func (k *aigwKeyFlags) stdinUse() aigwStdinUse {
	if k.stdin {
		return aigwStdinSecret
	}
	return aigwStdinNone
}

// resolve walks the provider key ladder: stdin, file, the named variable,
// then (when no source was named) the provider's usual variable.
func (k *aigwKeyFlags) resolve(cmd *cobra.Command, defaultEnv string) (aigwadmin.Secret, error) {
	if k.perDeveloper {
		if k.stdin || k.file != "" || k.env != "" {
			return aigwadmin.Secret{}, errors.New("--per-developer takes no provider key: each member brings their own")
		}
		return aigwadmin.Secret{}, nil
	}
	var inputs []aigwadmin.Input
	if k.stdin {
		v, err := readSecretLine(cmd.InOrStdin(), "provider key")
		if err != nil {
			return aigwadmin.Secret{}, err
		}
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceStdin, Present: true, Value: v})
	}
	if k.file != "" {
		v, err := aigwReadOwnerOnlyFile(k.file, "provider key")
		if err != nil {
			return aigwadmin.Secret{}, err
		}
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceFile, Present: true, Value: v, Name: k.file})
	}
	envName := k.env
	if envName == "" && len(inputs) == 0 {
		envName = defaultEnv
	}
	if envName != "" {
		v, ok := os.LookupEnv(envName)
		if !ok && k.env != "" {
			return aigwadmin.Secret{}, fmt.Errorf("environment variable %s is not set", k.env)
		}
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceEnv, Present: ok, Value: v, Name: envName})
	}
	return aigwadmin.ResolveSecret(inputs)
}

// aigwPrintJSON writes v as indented JSON.
func aigwPrintJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newAIGWStatusCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the organization's AI gateway: its address, upstreams and next step",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			st, err := s.svc.Status(cmd.Context())
			if err != nil {
				return err
			}
			st.OrgName, st.OrgURL = s.org.OrgName, s.org.URL
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, st)
			}
			fmt.Fprintf(out, "organization: %s (%s)\n", aigwOr(st.OrgName, s.org.OrgID), st.OrgURL)
			kind := "self-hosted"
			if st.Pooled {
				kind = "hosted"
			}
			fmt.Fprintf(out, "gateway: %s", kind)
			if st.BaseURL != "" {
				fmt.Fprintf(out, ", apps send to %s", st.BaseURL)
			} else if st.Listener != "" {
				fmt.Fprintf(out, ", listening on %s (no public address stated)", st.Listener)
			}
			fmt.Fprintln(out)
			if st.Admission != "" {
				fmt.Fprintf(out, "admission: %s; when the store fails: %s\n", st.Admission, aigwOr(st.OnStoreError, "closed"))
			}
			fmt.Fprintf(out, "upstreams: %d (%d on)\n", len(st.Upstreams), st.Enabled)
			for _, u := range st.Upstreams {
				fmt.Fprintf(out, "  %s\n", aigwUpstreamLine(u))
			}
			if st.Next != "" {
				fmt.Fprintf(out, "next: %s\n", st.Next)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	return cmd
}

func aigwOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func aigwUpstreamLine(u aigwadmin.Upstream) string {
	state := "on"
	if !u.Enabled {
		state = "off"
	}
	key := "organization key held"
	switch {
	case u.CredentialMode == "per_developer":
		key = "each member's own key"
	case !u.HasSecret:
		key = "no key held"
	}
	return fmt.Sprintf("%-20s %-18s %-3s %s, %s", u.UpstreamID, u.Kind, state, u.BaseURL, key)
}

func newAIGWProvidersCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "providers",
		Short: "List the providers `setup --provider` knows and whether this organization can take each",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			views, offer, err := s.svc.Providers(cmd.Context())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, map[string]any{"providers": views, "offer": offer})
			}
			for _, v := range views {
				state := "yes"
				if !v.Offered {
					state = "no: " + v.Reason
				}
				where := v.BaseURL
				if v.NeedsBaseURL {
					where = "(--base-url required)"
				}
				fmt.Fprintf(out, "%-18s %-30s %-18s %s  [%s]\n", v.ID, v.Name, v.Kind, where, state)
			}
			kinds := append([]string(nil), offer.Kinds...)
			sort.Strings(kinds)
			fmt.Fprintf(out, "kinds this gateway accepts (for `upstreams add`): %s\n", strings.Join(kinds, ", "))
			return nil
		},
	}
	cmd.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	return cmd
}

func newAIGWSetupCmd(f *aigwFlags) *cobra.Command {
	var (
		in   aigwadmin.SetupInput
		keys aigwKeyFlags
	)
	cmd := &cobra.Command{
		Use:   "setup --provider <id>",
		Short: "Add a provider to the organization's AI gateway (for example --provider gemini)",
		Long: "Adds an upstream for a provider the gateway can forward to, with the\n" +
			"provider's own key, which the organization seals. Run `observer aigateway\n" +
			"providers` for the ids. The key is read from --key-stdin, --key-file or\n" +
			"--key-env; with none of them, from the provider's usual variable (for\n" +
			"gemini, GEMINI_API_KEY). It is never read from the command line and never\n" +
			"printed. --per-developer adds an upstream each member uses with their own key.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, ok := aigwadmin.ProviderByID(in.Provider)
			if !ok {
				return fmt.Errorf("unknown provider %q; one of: %s", in.Provider, strings.Join(aigwadmin.ProviderIDs(), ", "))
			}
			s, cleanup, err := openAIGW(cmd, f, keys.stdinUse())
			if err != nil {
				return err
			}
			defer cleanup()
			in.PerDeveloper = keys.perDeveloper
			if in.Secret, err = keys.resolve(cmd, p.KeyEnv); err != nil {
				return err
			}
			u, err := s.svc.Setup(cmd.Context(), in)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, u)
			}
			fmt.Fprintf(out, "added upstream %s on %s\n  %s\n", u.UpstreamID, aigwOr(s.org.OrgName, s.org.URL), aigwUpstreamLine(u))
			fmt.Fprintf(out, "next: `observer aigateway keys mint --out <file>`, then `observer aigateway env --upstream %s --key-file <file>`\n", u.UpstreamID)
			return nil
		},
	}
	cmd.Flags().StringVar(&in.Provider, "provider", "", "The provider's id (see 'observer aigateway providers')")
	cmd.Flags().StringVar(&in.UpstreamID, "id", "", "The upstream's id (default: the provider's id)")
	cmd.Flags().StringVar(&in.Name, "name", "", "The upstream's display name (default: the provider's name)")
	cmd.Flags().StringVar(&in.BaseURL, "base-url", "", "The provider's address, replacing the preset's (required for azure-openai and openai-compatible)")
	cmd.Flags().StringVar(&in.APIVersion, "api-version", "", "The API version (Azure OpenAI)")
	cmd.Flags().StringVar(&in.DataControl, "data-control", "", "self_hosted, contract, zdr or unspecified (default)")
	cmd.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	keys.register(cmd)
	_ = cmd.MarkFlagRequired("provider")
	return cmd
}

func newAIGWUpstreamsCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upstreams",
		Short: "List, add or turn off the gateway's upstreams",
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the gateway's upstreams (no key is shown; whether one is held is)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			c, err := s.svc.Catalog(cmd.Context())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, map[string]any{"upstreams": c.Upstreams})
			}
			if len(c.Upstreams) == 0 {
				fmt.Fprintln(out, "no upstream yet: run `observer aigateway setup --provider <id> --key-stdin`")
				return nil
			}
			for _, u := range c.Upstreams {
				fmt.Fprintln(out, aigwUpstreamLine(u))
			}
			return nil
		},
	}
	list.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")

	var (
		add  aigwadmin.AddInput
		keys aigwKeyFlags
	)
	addCmd := &cobra.Command{
		Use:   "add --id <id> --kind <kind> --base-url <url>",
		Short: "Add an upstream by kind and address (for a provider `setup` has no preset for)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, cleanup, err := openAIGW(cmd, f, keys.stdinUse())
			if err != nil {
				return err
			}
			defer cleanup()
			add.PerDeveloper = keys.perDeveloper
			if add.Secret, err = keys.resolve(cmd, ""); err != nil {
				return err
			}
			u, err := s.svc.Add(cmd.Context(), add)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, u)
			}
			fmt.Fprintf(out, "added upstream %s\n  %s\n", u.UpstreamID, aigwUpstreamLine(u))
			return nil
		},
	}
	addCmd.Flags().StringVar(&add.UpstreamID, "id", "", "The upstream's id")
	addCmd.Flags().StringVar(&add.Name, "name", "", "The upstream's display name (default: its id)")
	addCmd.Flags().StringVar(&add.Kind, "kind", "", "The gateway kind (see 'observer aigateway providers')")
	addCmd.Flags().StringVar(&add.BaseURL, "base-url", "", "The provider's address")
	addCmd.Flags().StringVar(&add.APIVersion, "api-version", "", "The API version (Azure OpenAI)")
	addCmd.Flags().StringVar(&add.DataControl, "data-control", "", "self_hosted, contract, zdr or unspecified (default)")
	addCmd.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	keys.register(addCmd)
	for _, n := range []string{"id", "kind", "base-url"} {
		_ = addCmd.MarkFlagRequired(n)
	}

	var yes bool
	disable := &cobra.Command{
		Use:   "disable <id> --yes",
		Short: "Turn an upstream off (the organization keeps the row, disabled)",
		Long: "Turns the upstream off: the gateway sends it nothing. The organization's\n" +
			"admin API has no route that deletes an upstream, so the row and its sealed\n" +
			"key stay, disabled; delete it in the dashboard if you want it gone.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !yes {
				return fmt.Errorf("this turns upstream %s off for every app and member: run it again with --yes", args[0])
			}
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			u, err := s.svc.Disable(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, u)
			}
			fmt.Fprintf(out, "upstream %s is off (kept, disabled)\n", u.UpstreamID)
			return nil
		},
	}
	disable.Flags().BoolVar(&yes, "yes", false, "Confirm the change")
	disable.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	cmd.AddCommand(list, addCmd, disable)
	return cmd
}

func newAIGWKeysCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "Mint gateway keys for apps",
	}
	var (
		in    aigwadmin.MintInput
		out   string
		force bool
	)
	mint := &cobra.Command{
		Use:   "mint --out <file>",
		Short: "Mint a gateway key and write it to a file only you can read (it is never printed)",
		Long: "Mints a gateway key (sbo-vk-...) bound to a member (default: you, the member\n" +
			"this machine is signed in as) and, with --service, to one app. The\n" +
			"organization shows a key once: it is written to --out, created readable by\n" +
			"you only, and never printed. Then `observer aigateway env --key-file <file>`\n" +
			"prints the app's settings, reading the key from the file when they run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(out) == "" {
				return errors.New("--out <file> is required: the key is written there and never printed")
			}
			if _, err := os.Lstat(out); err == nil && !force {
				return fmt.Errorf("%s already exists; pass --force to replace it", out)
			}
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			if in.UserID == "" {
				in.UserID = s.org.UserID
			}
			m, err := s.svc.Mint(cmd.Context(), in)
			if err != nil {
				return err
			}
			if err := aigwWriteKeyFile(out, m.Plaintext, force); err != nil {
				return fmt.Errorf("the key %s was minted but could not be written (%w); revoke it in the dashboard", m.KeyID, err)
			}
			w := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(w, map[string]any{"key_id": m.KeyID, "kind": m.Kind, "service": m.Service, "label": m.Label, "key_file": out})
			}
			fmt.Fprintf(w, "minted gateway key %s", m.KeyID)
			if m.Service != "" {
				fmt.Fprintf(w, " for service %s", m.Service)
			}
			fmt.Fprintf(w, "; written to %s (readable by you only, never printed)\n", out)
			fmt.Fprintf(w, "next: `observer aigateway env --key-file %s`\n", aigwadmin.ShellQuote(out))
			return nil
		},
	}
	mint.Flags().StringVar(&out, "out", "", "The file to write the key to (created readable by you only)")
	mint.Flags().BoolVar(&force, "force", false, "Replace --out if it exists")
	mint.Flags().StringVar(&in.UserID, "user", "", "The member id to bind the key to (default: you)")
	mint.Flags().StringVar(&in.Service, "service", "", "Bind the key to one app's service name (an app key)")
	mint.Flags().StringVar(&in.Label, "label", "", "Your own words for the key")
	mint.Flags().IntVar(&in.TTLHours, "ttl-hours", 0, "Hours the key lives (default: the organization's)")
	mint.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON (without the key)")
	cmd.AddCommand(mint)
	return cmd
}

// aigwWriteKeyFile writes a minted key to path, readable by this user only:
// an exclusive owner-only create, or with replace a temp owner-only file in
// the same directory renamed over path.
func aigwWriteKeyFile(path, key string, replace bool) error {
	var (
		fh  *os.File
		err error
	)
	if replace {
		fh, err = fsatomic.CreateTempOwnerOnly(filepath.Dir(path), ".sbo-key-*")
	} else {
		fh, err = fsatomic.CreateOwnerOnly(path)
	}
	if err != nil {
		return err
	}
	tmp := fh.Name()
	_, werr := fh.WriteString(key + "\n")
	cerr := fh.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.Join(werr, cerr)
	}
	if replace {
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}

func newAIGWPolicyCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Show or set the gateway's model policy",
	}
	show := &cobra.Command{
		Use:   "show",
		Short: "Show the effective model policy (the stored one, or the built-in default)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			p, err := s.svc.PolicyShow(cmd.Context())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, p)
			}
			origin := "the built-in default (none stored)"
			if p.Stored {
				origin = fmt.Sprintf("stored, version %d", p.Version)
				if p.UpdatedBy != "" {
					origin += ", by " + p.UpdatedBy
				}
			}
			fmt.Fprintf(out, "model policy: %s\n", origin)
			return aigwPrintJSON(out, p.Policy)
		},
	}
	show.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")

	var (
		file  string
		stdin bool
		yes   bool
	)
	set := &cobra.Command{
		Use:   "set (--file <policy.json> | --stdin) --yes",
		Short: "Replace the model policy with a JSON document",
		Long: "Replaces the organization's model policy. The document is one JSON object\n" +
			"with the fields default_allow, role_tiers, team_tiers, max_output_tokens and\n" +
			"default_max_output_tokens; `observer aigateway policy show --json` prints the\n" +
			"current one to start from. The organization validates it before storing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (file == "") == !stdin {
				return errors.New("pass exactly one of --file <policy.json> or --stdin")
			}
			if !yes {
				return errors.New("this replaces the organization's model policy for every member and app: run it again with --yes")
			}
			use := aigwStdinNone
			if stdin {
				use = aigwStdinSecret
			}
			var doc []byte
			var err error
			if stdin {
				if f.tokenStdin {
					return errors.New("--token-stdin and --stdin cannot both read stdin: keep the token with `observer aigateway token set`, or pass --token-file or " + aigwadmin.TokenEnv)
				}
				doc, err = aigwReadBounded(cmd.InOrStdin())
			} else {
				var fh *os.File
				if fh, err = os.Open(file); err == nil { //nolint:gosec // G304: the user names their own policy file.
					doc, err = aigwReadBounded(fh)
					_ = fh.Close()
				}
			}
			if err != nil {
				return fmt.Errorf("read the policy: %w", err)
			}
			if _, err := aigwadmin.CheckPolicyDocument(doc); err != nil {
				return err
			}
			s, cleanup, err := openAIGW(cmd, f, use)
			if err != nil {
				return err
			}
			defer cleanup()
			p, err := s.svc.PolicySet(cmd.Context(), doc)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if f.asJSON {
				return aigwPrintJSON(out, p)
			}
			fmt.Fprintf(out, "model policy stored, version %d\n", p.Version)
			return nil
		},
	}
	set.Flags().StringVar(&file, "file", "", "The policy document")
	set.Flags().BoolVar(&stdin, "stdin", false, "Read the policy document from stdin")
	set.Flags().BoolVar(&yes, "yes", false, "Confirm the change")
	set.Flags().BoolVar(&f.asJSON, "json", false, "Print JSON")
	cmd.AddCommand(show, set)
	return cmd
}

func newAIGWEnvCmd(f *aigwFlags) *cobra.Command {
	var upstream, keyFile, format string
	cmd := &cobra.Command{
		Use:   "env [--upstream <id>] [--key-file <file>]",
		Short: "Print the gateway's address and the environment lines an app needs",
		Long: "Prints SUPERBASED_AI_GATEWAY_URL and SUPERBASED_AI_GATEWAY_KEY (read by the\n" +
			"superbased SDK helpers) and the provider client's own variables. The key is\n" +
			"never printed: the shell form reads it from --key-file when the lines run\n" +
			"(eval \"$(observer aigateway env --key-file app.key)\"). --format dotenv\n" +
			"prints a .env body, json a document.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keyFile != "" {
				abs, err := filepath.Abs(keyFile)
				if err != nil {
					return err
				}
				if _, err := os.Stat(abs); err != nil {
					return fmt.Errorf("key file: %w", err)
				}
				keyFile = abs
			}
			s, cleanup, err := openAIGW(cmd, f, aigwStdinNone)
			if err != nil {
				return err
			}
			defer cleanup()
			a, err := s.svc.Address(cmd.Context())
			if err != nil {
				return err
			}
			res, err := aigwadmin.EnvLines(a, upstream, keyFile)
			if err != nil {
				return err
			}
			text, err := aigwadmin.Render(res, format)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), text)
			return err
		},
	}
	cmd.Flags().StringVar(&upstream, "upstream", "", "The upstream an app calls (default: the only enabled one)")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "The file 'keys mint --out' wrote")
	cmd.Flags().StringVar(&format, "format", aigwadmin.FormatShell, "shell, dotenv or json")
	return cmd
}

func newAIGWTokenCmd(f *aigwFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Keep the organization admin API token on this machine, or remove it",
	}
	set := &cobra.Command{
		Use:   "set",
		Short: "Read an admin API token from stdin and keep it in this machine's keychain",
		Long: "Reads an organization admin API token (sbo-at-..., with admin:aigateway) from\n" +
			"stdin and keeps it in this machine's keychain (or, where there is none, in a\n" +
			"file only you can read), where `observer aigateway` and its MCP tools find it.\n" +
			"It is never taken from the command line and never printed.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigFile(f.configPath)
			if err != nil {
				return err
			}
			v, err := readSecretLine(cmd.InOrStdin(), "admin API token")
			if err != nil {
				return err
			}
			tok, err := aigwadmin.ResolveToken([]aigwadmin.Input{{Source: aigwadmin.SourceStdin, Present: true, Value: v}})
			if err != nil {
				return err
			}
			ks := aigwKeystore(cfg)
			if err := ks.Set(aigwadmin.KeystoreRecord, tok.Reveal()); err != nil {
				return fmt.Errorf("keep the token: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "admin API token kept in this machine's %s (never printed)\n", ks.Backend())
			if d := ks.SecurityDiagnostic(); d != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+d)
			}
			return nil
		},
	}
	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Remove the admin API token from this machine (it is not revoked)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigFile(f.configPath)
			if err != nil {
				return err
			}
			if err := aigwKeystore(cfg).Delete(aigwadmin.KeystoreRecord); err != nil {
				return fmt.Errorf("remove the token: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "admin API token removed from this machine; it is still live on the organization until you revoke it in the dashboard")
			return nil
		},
	}
	status := &cobra.Command{
		Use:   "status",
		Short: "Say where the admin API token would be read from (never the token)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigFile(f.configPath)
			if err != nil {
				return err
			}
			if f.tokenStdin {
				return errors.New("token status does not read stdin")
			}
			tok, err := aigwResolveToken(cmd, f, cfg)
			if err != nil {
				fmt.Fprintln(cmd.OutOrStdout(), err.Error())
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "admin API token: from %s\n", tok.Source())
			return nil
		},
	}
	cmd.AddCommand(set, clearCmd, status)
	return cmd
}
