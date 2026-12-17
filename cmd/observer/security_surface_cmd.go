//go:build !sbo_omit_security && !sbo_omit_security_surface && !sbo_omit_security_dast

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secsurface"
	"github.com/marmutapp/superbased-observer/internal/secsurfacenet"
)

// security_surface_cmd.go is `observer security surface`: the Domains
// check's verbs. Every one is the person's: guard rule R-165 denies an
// agent the whole verb tree.

func securitySurfaceSubcommands() []*cobra.Command { return []*cobra.Command{newSecuritySurfaceCmd()} }

func surfaceEnvOf(cmd *cobra.Command) (surfaceEnv, error) {
	configPath, _ := cmd.Flags().GetString("config")
	return openSurfaceEnv(configPath)
}

func newSecuritySurfaceCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "surface",
		Short: "Check web hosts of domains you proved you own (beta; component security.surface, opt-in)",
		Long: "The Domains check looks at web hosts under a domain you own, from the outside: about 10\n" +
			"web ports, the certificate, exposed files and panels, and optionally nuclei's templates.\n" +
			"It only ever checks hosts you have proved you own (a DNS TXT record or a file on the\n" +
			"site, checked again before every run) and ticked. Private, loopback, link-local and\n" +
			"cloud metadata addresses are refused, no redirect off the host is followed, and a\n" +
			"host pointing at someone else's service is listed and not checked. You start every\n" +
			"run; an agent cannot (guard R-165).\n\n" + secsurface.BetaNote,
	}
	c.AddCommand(newSurfaceListCmd(), newSurfaceAddCmd(), newSurfaceRemoveCmd(), newSurfaceHostCmd(), newSurfaceProveCmd(),
		newSurfaceRunCmd(), newSurfaceTemplatesCmd(), newSurfaceCertSpotterCmd())
	return c
}

func newSurfaceListCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List the domains you added, their hosts and the last run",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			f, err := e.read()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(w).Encode(f.Domains)
			}
			if len(f.Domains) == 0 {
				fmt.Fprintln(w, "No domains added. Add one with: observer security surface add <domain>")
				return nil
			}
			for _, d := range f.Domains {
				fmt.Fprintf(w, "%s (proof by %s)\n", d.Name, d.Method)
				for _, h := range d.Hosts {
					mark := "[ ]"
					if d.Ticks(h) {
						mark = "[x]"
					}
					fmt.Fprintf(w, "  %s %s\n", mark, h)
				}
				if l, ok := e.readLast(d.Name); ok {
					fmt.Fprintf(w, "  last run %s: proven %v", l.Result.Finished.Local().Format(time.RFC3339), l.Result.Proven)
					for _, r := range l.Recorded {
						fmt.Fprintf(w, "; %s %s (%d findings)", r.Driver, r.Outcome, r.Findings)
					}
					fmt.Fprintln(w)
				}
			}
			fmt.Fprintf(w, "Limits: %s.\n", e.limits())
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func newSurfaceAddCmd() *cobra.Command {
	var method string
	var yes bool
	c := &cobra.Command{
		Use:   "add <domain>",
		Short: "Add a domain you own (asks for your accept) and print the proof to publish",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			d, err := secsurface.ValidateDomain(args[0])
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintln(w, surfaceAcceptText(d))
			if !yes {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					return errors.New("nothing added: re-run with --yes to accept, or answer on a terminal")
				}
				fmt.Fprintf(w, "\nAdd %s and accept these checks? [y/N] ", d)
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
					fmt.Fprintln(w, "Nothing added.")
					return nil
				}
			}
			ent, err := e.addDomain(d, secsurface.Method(method), "cli")
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "\nAdded %s. Nothing has been sent to it.\n%s\nThen run: observer security surface prove %s\n", ent.Name, surfaceProofHelp(ent), ent.Name)
			return nil
		},
	}
	c.Flags().StringVar(&method, "method", "dns", "how you prove you own it: dns (a TXT record) or file (a file on the site)")
	c.Flags().BoolVar(&yes, "yes", false, "accept the checks without asking")
	return c
}

func newSurfaceRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <domain>",
		Short: "Remove a domain (its findings stay until you close them)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			if err := e.removeDomain(args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Removed.")
			return nil
		},
	}
}

func newSurfaceHostCmd() *cobra.Command {
	c := &cobra.Command{Use: "host", Short: "Add, remove, tick or untick a host of a domain"}
	for _, op := range []struct{ use, short, op string }{
		{"add <domain> <host>", "Add a host under the domain, ticked", "add"},
		{"remove <domain> <host>", "Remove a host", "remove"},
		{"tick <domain> <host>", "Tick a host for checking", "tick"},
		{"untick <domain> <host>", "Untick a host (a run with an unticked host closes no finding)", "untick"},
	} {
		c.AddCommand(&cobra.Command{
			Use: op.use, Short: op.short, Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				e, err := surfaceEnvOf(cmd)
				if err != nil {
					return err
				}
				if err := e.changeHost(args[0], args[1], op.op); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), "Done.")
				return nil
			},
		})
	}
	return c
}

func newSurfaceProveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "prove <domain>",
		Short: "Check the proof now (DNS only for a TXT record; one GET for a file); nothing else is sent",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			f, err := e.read()
			if err != nil {
				return err
			}
			ent, err := f.find(args[0])
			if err != nil {
				return err
			}
			d := ent.Domain
			d.Ticked = nil
			res := secsurface.Run(cmd.Context(), secsurface.Input{Domain: d, Limits: e.limits()}, secsurfacenet.New(), nil)
			w := cmd.OutOrStdout()
			if res.Proven {
				fmt.Fprintf(w, "Proven: %s.\n", res.ProofDetail)
				return nil
			}
			fmt.Fprintf(w, "Not proven: %s.\n%s\n", res.ProofDetail, surfaceProofHelp(*ent))
			return nil
		},
	}
}

func newSurfaceRunCmd() *cobra.Command {
	var exposure, attack, asJSON bool
	c := &cobra.Command{
		Use:   "run <domain>",
		Short: "Prove the domain again and check its ticked hosts (Ctrl-C stops)",
		Long: "Checks the domain's proof again, then each ticked host: its DNS, about 10 web ports, the\n" +
			"certificate and the HTTP checks for exposed files and panels. --exposure adds nuclei's\n" +
			"exposure, panel and version templates; --attack adds the templates that send a working\n" +
			"attack. Intrusive, denial-of-service, brute-force and fuzzing templates are always left\n" +
			"out. A limit that stops the run is named in the report. Ctrl-C stops it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			var ticks []secsurface.Tick
			if exposure {
				ticks = append(ticks, secsurface.TickExposure)
			}
			if attack {
				ticks = append(ticks, secsurface.TickAttack)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			w := cmd.OutOrStdout()
			progress := func(r secsurface.Result) {
				if !asJSON && len(r.Hosts) > 0 {
					fmt.Fprintln(w, surfaceHostLine(r.Hosts[len(r.Hosts)-1]))
				}
			}
			last, err := e.run(ctx, args[0], ticks, surfaceManaged(e.configPath), progress)
			if asJSON {
				if jerr := json.NewEncoder(w).Encode(last); jerr != nil {
					return jerr
				}
				return err
			}
			printSurfaceReport(w, last)
			return err
		},
	}
	c.Flags().BoolVar(&exposure, "exposure", false, "also run nuclei's exposure, panel and version templates")
	c.Flags().BoolVar(&attack, "attack", false, "also run nuclei's templates that send a working attack")
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func printSurfaceReport(w io.Writer, l surfaceLast) {
	r := l.Result
	if !r.Proven {
		fmt.Fprintf(w, "Not proven: %s. Nothing was sent to any host.\n", r.ProofDetail)
	} else {
		fmt.Fprintf(w, "Proven by %s.\n", r.ProofDetail)
	}
	for _, h := range r.Hits {
		fmt.Fprintf(w, "  finding %s at %s: %s\n", h.Check, h.Location(), h.Evidence)
	}
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			for _, tr := range p.Ticks {
				if !tr.Completed && tr.Reason != "" {
					fmt.Fprintf(w, "  %s: nuclei %s on port %d did not complete (%s); older findings there stay open\n", h.Host, tr.Tick, p.Port, tr.Reason)
				}
			}
		}
	}
	if len(r.Found) > 0 {
		fmt.Fprintf(w, "Names seen in certificates, not checked until you add them: %s\n", strings.Join(r.Found, ", "))
	}
	if r.LimitStopped {
		fmt.Fprintf(w, "A limit stopped the run (%s). Raise it under [security.surface] to check further.\n", r.Limits)
	}
	if r.Stopped {
		fmt.Fprintln(w, "The run was stopped.")
	}
	for _, rec := range l.Recorded {
		// Older findings close only where this run checked in full (a port
		// that answered or refused, a name that is gone, a removed host).
		done := fmt.Sprintf("%d older finding(s) closed where it checked in full, the rest kept", rec.Closed)
		if rec.Complete {
			done = fmt.Sprintf("%d older finding(s) closed", rec.Closed)
		}
		fmt.Fprintf(w, "%s: %s, %d finding(s), %d new, %s.\n", rec.Driver, rec.Outcome, rec.Findings, rec.New, done)
	}
}

func newSurfaceTemplatesCmd() *cobra.Command {
	c := &cobra.Command{Use: "templates", Short: "Install or check the pinned nuclei templates"}
	var fromDir string
	install := &cobra.Command{
		Use:   "install",
		Short: "Install nuclei-templates " + secsurface.TemplatesVersion + ", checked by digest",
		Long: "Downloads nuclei-templates " + secsurface.TemplatesVersion + " (commit " + secsurface.TemplatesCommit + ") from\n" +
			secsurface.TemplatesArchiveURL + "\n(github.com and codeload.github.com only), keeps only the templates the two nuclei\n" +
			"ticks run and the licence, and installs them only when their digest is the pinned one.\n" +
			"--from-dir installs from a checkout of that commit on this machine instead (nothing is\n" +
			"fetched). nuclei-templates is MIT licensed; its licence is kept beside the templates.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			if surfaceManaged(e.configPath) {
				return errSurfaceTemplatesManaged
			}
			dest, err := surfaceTemplatesDir()
			if err != nil {
				return err
			}
			var got secsurfacenet.TemplatesInstalled
			if fromDir != "" {
				abs, aerr := filepath.Abs(fromDir)
				if aerr != nil {
					return aerr
				}
				got, err = secsurfacenet.InstallTemplatesFromDir(abs, dest)
			} else {
				ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
				defer cancel()
				got, err = secsurfacenet.DownloadTemplates(ctx, dest)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Installed %d templates at %s (digest %s, the pinned one).\n", got.Files, got.Dir, got.Digest)
			return nil
		},
	}
	install.Flags().StringVar(&fromDir, "from-dir", "", "a checkout of the pinned commit on this machine")
	status := &cobra.Command{
		Use: "status", Short: "Check the installed templates against the pin", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dest, err := surfaceTemplatesDir()
			if err != nil {
				return err
			}
			got, err := secsurfacenet.CheckTemplates(dest)
			if err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Not installed or not the pinned release: %v\n", err)
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Installed: %d templates, digest %s (pinned %s).\n", got.Files, got.Digest, secsurface.TemplatesVersion)
			return nil
		},
	}
	c.AddCommand(install, status)
	return c
}

func newSurfaceCertSpotterCmd() *cobra.Command {
	c := &cobra.Command{Use: "certspotter", Short: "Set or remove your own Cert Spotter key (kept in the system keychain)"}
	set := &cobra.Command{
		Use:   "set",
		Short: "Read your Cert Spotter key from standard input and keep it in the system keychain",
		Long: "Reads the key from standard input (it is not echoed and never printed or logged) and\n" +
			"keeps it in the system keychain. With a key, each run lists the names under the domain\n" +
			"that certificate logs have seen, asked of api.certspotter.com with your key after the\n" +
			"proof holds. The names are listed, never checked until you add them.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			var key string
			if term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Fprint(cmd.OutOrStdout(), "Cert Spotter key: ")
				b, rerr := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(cmd.OutOrStdout())
				if rerr != nil {
					return rerr
				}
				key = string(b)
			} else {
				b, rerr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4096))
				if rerr != nil {
					return rerr
				}
				key = string(b)
			}
			key = strings.TrimSpace(key)
			if key == "" {
				return errors.New("no key was given")
			}
			ks := keystore.Open(surfaceKeystoreService, filepath.Dir(filepath.Dir(e.dir)), nil)
			if err := ks.Set(surfaceKeystoreRecord, key); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Kept in the %s store.\n", ks.Backend())
			return nil
		},
	}
	remove := &cobra.Command{
		Use: "remove", Short: "Remove the Cert Spotter key", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := surfaceEnvOf(cmd)
			if err != nil {
				return err
			}
			if err := keystore.Open(surfaceKeystoreService, filepath.Dir(filepath.Dir(e.dir)), nil).Delete(surfaceKeystoreRecord); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Removed.")
			return nil
		},
	}
	c.AddCommand(set, remove)
	return c
}
