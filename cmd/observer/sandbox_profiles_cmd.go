//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// `observer sandbox profiles ls|show|create|edit|dup|rm`: the connected
// SandHold node's sandbox profiles (SandHold decision 2026-12-01), over the
// shared client in internal/sandboxremote/sandhold that the dashboard's
// Profiles card uses too. SandHold keeps them; Observer keeps only the
// default profile's name ([terminal.sandbox.sandhold].template). An edit
// reads the profile, applies the options given and saves it with the ETag
// it read, so a change made elsewhere in between is refused ("reload"),
// never overwritten. Creating, changing, copying and deleting a profile is
// the person's call (guard rule R-165); ls and show only read. A profile
// links org secrets by name only: no command here shows a secret's value.

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxProfilesCmd)
}

// sandholdCLIConn is one command's connection to the node: the API and the
// credential's secrets, which every error is redacted against.
type sandholdCLIConn struct {
	api     *sandhold.Client
	secrets []string
}

// sandholdCLIConnect opens the node for a profiles or secrets command, over
// the row's own credential (SANDHOLD_API_KEY with SANDHOLD_URL, the org
// connection, or the saved sign-in), as `observer sandbox whoami` does.
func sandholdCLIConnect(cfgPath, verb string) (sandholdCLIConn, error) {
	deps, err := sandholdDefaultDeps(cfgPath)
	if err != nil {
		return sandholdCLIConn{}, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	api, cred, err := sandholdAPIFor(deps.observerDir)
	if err != nil {
		return sandholdCLIConn{}, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	return sandholdCLIConn{api: api, secrets: cred.Secrets()}, nil
}

// out is the command's output with the node's strings made plain and the
// credential taken out, should the node ever echo it.
func (c sandholdCLIConn) out(cmd *cobra.Command) io.Writer {
	return sandhold.PlainWriter(sandholdRedactWriter{w: cmd.OutOrStdout(), secrets: c.secrets})
}

// sandholdRedactWriter writes through w with every secret redacted. A
// secret is never split across writes here: each line, and each tabwriter
// cell, is one write.
type sandholdRedactWriter struct {
	w       io.Writer
	secrets []string
}

func (r sandholdRedactWriter) Write(b []byte) (int, error) {
	if _, err := io.WriteString(r.w, sandboxremote.Redact(string(b), r.secrets)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// fail says a node call's failure, never the credential.
func (c sandholdCLIConn) fail(verb string, err error) error {
	return fmt.Errorf("sandbox %s: %s", verb, sandboxremote.Redact(err.Error(), c.secrets))
}

// profileFlags are the setup options create and edit share. An option not
// given leaves the profile's value (edit) or the node's default (create).
type profileFlags struct {
	about, isolation, image, workdir, init, cpu, memory, disk string
	allow, packages, secrets, env                             []string
	open, noNetwork, shared, personal                         bool
	timeout                                                   time.Duration
}

func (p *profileFlags) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&p.about, "about", "", "what the profile is for, in a few words")
	fl.StringVar(&p.isolation, "isolation", "", "shared, shielded, sealed or vault (see 'observer sandbox targets')")
	fl.StringVar(&p.image, "image", "", "the image to start from (default: the node's)")
	fl.StringSliceVar(&p.allow, "allow", nil, "a host the sandbox may reach (repeatable; replaces the profile's list)")
	fl.BoolVar(&p.open, "open", false, "an open network, where the node and your org allow one")
	fl.BoolVar(&p.noNetwork, "no-network", false, "no network at all")
	fl.StringSliceVar(&p.packages, "package", nil, "a Debian package installed before hand-over (repeatable; the network must allow deb.debian.org)")
	fl.StringSliceVar(&p.secrets, "secret", nil, "link an org secret by name (repeatable): a bound one is a placeholder in the sandbox and its hosts join the network ('observer sandbox secrets ls')")
	fl.StringSliceVar(&p.env, "env", nil, "a plain NAME=value variable, not secret (repeatable)")
	fl.StringVar(&p.workdir, "workdir", "", "where commands and terminals start, for example /workspace/app")
	fl.StringVar(&p.init, "init", "", "a setup command run once as the sandbox's user")
	fl.StringVar(&p.cpu, "cpu", "", "CPUs, for example 1 or 500m")
	fl.StringVar(&p.memory, "memory", "", "memory, for example 2Gi")
	fl.StringVar(&p.disk, "disk", "", "writable disk, for example 4Gi")
	fl.DurationVar(&p.timeout, "timeout", 0, "how long each sandbox lives, for example 30m")
	fl.BoolVar(&p.shared, "org", false, "an org profile every member can start (org admins only)")
	fl.BoolVar(&p.personal, "personal", false, "with edit: make an org profile personal again (org admins only)")
}

// apply puts the options given onto s.
func (p *profileFlags) apply(cmd *cobra.Command, s *sandhold.ProfileSave) error {
	set := func(name string) bool { return cmd.Flags().Changed(name) }
	u := &s.Setup
	if set("about") {
		s.About = p.about
	}
	if set("isolation") {
		u.Isolation = strings.ToLower(strings.TrimSpace(p.isolation))
	}
	if set("image") {
		u.Image = p.image
	}
	switch {
	case p.noNetwork && (p.open || len(p.allow) > 0):
		return errors.New("--no-network goes with neither --open nor --allow")
	case p.noNetwork:
		u.Network = nil
	case p.open:
		u.Network = &sandhold.CreateNetwork{Open: true}
	case set("allow"):
		u.Network = &sandhold.CreateNetwork{Allow: p.allow}
	}
	if set("package") {
		u.Packages = p.packages
	}
	if set("secret") {
		u.Secrets = p.secrets
	}
	if set("env") {
		u.Env = map[string]string{}
		for _, kv := range p.env {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return fmt.Errorf("--env %s is not NAME=value", sandhold.PlainLine(kv))
			}
			u.Env[k] = v
		}
	}
	if set("workdir") {
		u.Workdir = p.workdir
	}
	if set("init") {
		u.Init = p.init
	}
	if set("cpu") || set("memory") || set("disk") {
		if u.Size == nil {
			u.Size = &sandhold.ProfileSize{}
		}
		if set("cpu") {
			u.Size.CPU = p.cpu
		}
		if set("memory") {
			u.Size.Memory = p.memory
		}
		if set("disk") {
			u.Size.Disk = p.disk
		}
	}
	if set("timeout") {
		u.TimeoutSeconds = int64(p.timeout / time.Second)
	}
	switch {
	case p.shared && p.personal:
		return errors.New("--org and --personal: choose one")
	case p.shared:
		s.Shared = true
	case p.personal:
		s.Shared = false
	}
	return nil
}

func newSandboxProfilesCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "profiles",
		Short: "List, show, create, edit, copy and delete the SandHold node's sandbox profiles",
		// No alias: the guard's rows (R-165) name "sandbox profiles <verb>".
		Long: "A profile is a sandbox setup SandHold keeps under a name: isolation, network, packages,\n" +
			"secrets (by name), size, working folder and variables. Org admins keep the org's profiles;\n" +
			"every member can keep their own. A launch names one (the New Terminal dialog's profile\n" +
			"picker, or [terminal.sandbox.sandhold].template as the default), and its box gets the\n" +
			"profile's network: its hosts plus the hosts of the secrets it links, narrowed by any\n" +
			"host list this machine or your organization sets.",
	}
	cmd.PersistentFlags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	conn := func(verb string) (sandholdCLIConn, error) { return sandholdCLIConnect(cfgPath, "profiles "+verb) }
	cmd.AddCommand(newProfilesLsCmd(conn), newProfilesShowCmd(conn), newProfilesCreateCmd(conn), newProfilesEditCmd(conn), newProfilesDupCmd(conn), newProfilesRmCmd(conn))
	return cmd
}

// sandholdConnFunc opens the node for one verb.
type sandholdConnFunc func(verb string) (sandholdCLIConn, error)

func profilesJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newProfilesLsCmd(conn sandholdConnFunc) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List the profiles you may start: yours and your org's",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := conn("ls")
			if err != nil {
				return err
			}
			ps, err := c.api.ListProfiles(cmd.Context())
			if err != nil {
				return c.fail("profiles ls", err)
			}
			out := c.out(cmd)
			if asJSON {
				return profilesJSON(out, ps)
			}
			if len(ps) == 0 {
				_, _ = fmt.Fprintln(out, "No profiles yet. Make one with: observer sandbox profiles create <name> --isolation sealed --allow pypi.org")
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tKEPT FOR\tVERSION\tSETUP")
			for _, p := range ps {
				kept := "you"
				if p.Shared {
					kept = "org"
				} else if !p.Mine {
					kept = p.Owner
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", p.Name, kept, p.Version, p.Setup.Words())
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func newProfilesShowCmd(conn sandholdConnFunc) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "show <name>",
		Short: "Show what one profile sets up, with its secrets' names and hosts (never a value)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := conn("show")
			if err != nil {
				return err
			}
			p, err := c.api.GetProfile(cmd.Context(), args[0])
			if err != nil {
				return c.fail("profiles show", err)
			}
			out := c.out(cmd)
			if asJSON {
				return profilesJSON(out, p)
			}
			_, _ = fmt.Fprintf(out, "%s (%s, version %d, ETag %s)\n  %s\n", p.Name, p.Scope, p.Version, p.ETag, p.Setup.Words())
			if p.About != "" {
				_, _ = fmt.Fprintf(out, "  For: %s\n", p.About)
			}
			keys := make([]string, 0, len(p.Setup.Env))
			for k := range p.Setup.Env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				_, _ = fmt.Fprintf(out, "  %s=%s\n", k, p.Setup.Env[k])
			}
			if p.Setup.Init != "" {
				_, _ = fmt.Fprintf(out, "  Setup command: %s\n", sandhold.PlainLine(p.Setup.Init))
			}
			profileLinksSaid(out, p)
			_, _ = fmt.Fprintf(out, "  Saved by %s\n", p.Owner)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// profileSaid prints a saved profile.
func profileSaid(w io.Writer, verb string, p sandhold.Profile) {
	_, _ = fmt.Fprintf(w, "%s profile %s (%s, version %d)\n  %s\n", verb, p.Name, p.Scope, p.Version, p.Setup.Words())
	profileLinksSaid(w, p)
}

// profileLinksSaid prints a profile's linked secrets with their hosts and
// bound state (names and hosts only), the network a sandbox from it gets,
// and the node's warnings (a node from before 2026-12-02 sends none).
func profileLinksSaid(w io.Writer, p sandhold.Profile) {
	for _, l := range p.SecretLinks {
		_, _ = fmt.Fprintf(w, "  Secret %s: %s\n", l.Name, l.Words())
	}
	if p.Network != nil {
		_, _ = fmt.Fprintf(w, "  Network a sandbox gets: %s\n", p.Network.Words())
	}
	for _, x := range p.Warnings {
		_, _ = fmt.Fprintf(w, "  Warning: %s\n", x)
	}
	if p.StartNote != "" {
		_, _ = fmt.Fprintf(w, "  Start: %s\n", p.StartNote)
	}
}

// profileConflict turns a refused conditional write into the words to act on.
func profileConflict(err error, name string) error {
	switch {
	case errors.Is(err, sandhold.ErrProfileChanged):
		return fmt.Errorf("%w\nThe profile %s changed since it was read: run 'observer sandbox profiles show %s' and make the change again", err, name, name)
	case errors.Is(err, sandhold.ErrProfileExists):
		return fmt.Errorf("%w\nUse 'observer sandbox profiles edit %s' to change it, or another name", err, name)
	}
	return err
}

func newProfilesCreateCmd(conn sandholdConnFunc) *cobra.Command {
	var pf profileFlags
	cmd := &cobra.Command{
		Use:   "create <name> [options]",
		Short: "Create a profile (refused when the name is taken)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var s sandhold.ProfileSave
			if err := pf.apply(cmd, &s); err != nil {
				return err
			}
			c, err := conn("create")
			if err != nil {
				return err
			}
			p, err := c.api.SaveProfile(cmd.Context(), args[0], s, "")
			if err != nil {
				return c.fail("profiles create", profileConflict(err, args[0]))
			}
			profileSaid(c.out(cmd), "Created", p)
			return nil
		},
	}
	pf.register(cmd)
	return cmd
}

func newProfilesEditCmd(conn sandholdConnFunc) *cobra.Command {
	var (
		pf   profileFlags
		etag string
	)
	cmd := &cobra.Command{
		Use:   "edit <name> [options]",
		Short: "Change a profile: the options given replace its values, the rest stay",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := conn("edit")
			if err != nil {
				return err
			}
			cur, err := c.api.GetProfile(cmd.Context(), args[0])
			if err != nil {
				return c.fail("profiles edit", err)
			}
			if etag != "" && etag != cur.ETag && strings.Trim(etag, `"`) != strings.Trim(cur.ETag, `"`) {
				return c.fail("profiles edit", profileConflict(fmt.Errorf("%w: it is at %s now, not %s", sandhold.ErrProfileChanged, cur.ETag, sandhold.PlainLine(etag)), args[0]))
			}
			s := sandhold.ProfileSave{Setup: cur.Setup, About: cur.About, Shared: cur.Shared}
			if err := pf.apply(cmd, &s); err != nil {
				return err
			}
			p, err := c.api.SaveProfile(cmd.Context(), args[0], s, cur.ETag)
			if err != nil {
				return c.fail("profiles edit", profileConflict(err, args[0]))
			}
			profileSaid(c.out(cmd), "Saved", p)
			return nil
		},
	}
	pf.register(cmd)
	cmd.Flags().StringVar(&etag, "etag", "", "save only if the profile is still at this ETag or version (from 'show')")
	return cmd
}

func newProfilesDupCmd(conn sandholdConnFunc) *cobra.Command {
	return &cobra.Command{
		Use:   "dup <name> <new-name>",
		Short: "Copy a profile into a new personal one",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := conn("dup")
			if err != nil {
				return err
			}
			p, err := c.api.DuplicateProfile(cmd.Context(), args[0], args[1])
			if err != nil {
				return c.fail("profiles dup", profileConflict(err, args[1]))
			}
			profileSaid(c.out(cmd), "Copied "+args[0]+" to", p)
			return nil
		},
	}
}

func newProfilesRmCmd(conn sandholdConnFunc) *cobra.Command {
	var (
		etag string
		yes  bool
	)
	cmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Delete a profile (sandboxes started from it are not touched); asks first unless --yes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !sandhold.ValidProfileName(args[0]) {
				return fmt.Errorf("sandbox profiles rm: %q cannot be a profile's name", sandhold.PlainLine(args[0]))
			}
			if proceed, err := sandholdRmConfirm(cmd, "profiles", "profile", args[0], "Sandboxes started from it are not touched.", yes); !proceed || err != nil {
				return err
			}
			c, err := conn("rm")
			if err != nil {
				return err
			}
			if etag == "" {
				cur, err := c.api.GetProfile(cmd.Context(), args[0])
				if err != nil {
					return c.fail("profiles rm", err)
				}
				etag = cur.ETag
			} else if !strings.HasPrefix(etag, `"`) {
				etag = `"` + strings.TrimPrefix(etag, "v") + `"`
			}
			if err := c.api.DeleteProfile(cmd.Context(), args[0], etag); err != nil {
				return c.fail("profiles rm", profileConflict(err, args[0]))
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted profile %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&etag, "etag", "", "delete only if the profile is still at this ETag or version (from 'show')")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "delete without asking")
	return cmd
}

// sandholdRmConfirm asks before a delete: --yes skips the question, and
// with no terminal to ask in the delete is refused until --yes is given.
// ok is false when the person said no (nothing is deleted, and that is no
// error). It runs before the node is contacted.
func sandholdRmConfirm(cmd *cobra.Command, group, what, name, note string, yes bool) (ok bool, err error) {
	if yes {
		return true, nil
	}
	if !isInteractiveTerminal(cmd) {
		return false, fmt.Errorf("sandbox %s rm: run it again with --yes to delete %s %s (or answer in a terminal)", group, what, name)
	}
	ok, err = promptYesNo(cmd, "Delete "+what+" "+name+"? "+note+" [y/N] ")
	if err == nil && !ok {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Nothing was deleted.")
	}
	return ok, err
}
