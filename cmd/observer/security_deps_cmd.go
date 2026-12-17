//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/contentchan"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/hookctx"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secask"
	"github.com/marmutapp/superbased-observer/internal/secfeed"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// security_deps_cmd.go is `observer security deps` (security pillar plan
// sections 5.4, 8.3 and 8.5): the install gate's status, the online
// checks' disclosure, an offline index import (an air-gapped or managed
// node, or a test), and a dry-run check of one command against the
// installed index.

func securityDepsSubcommands() []*cobra.Command {
	cmd := &cobra.Command{
		Use:   "deps",
		Short: "Package checks: the install gate, its index and its online lane (component security.deps)",
	}
	cmd.AddCommand(newSecurityDepsStatusCmd(), newSecurityDepsDisclosureCmd(), newSecurityDepsImportCmd(), newSecurityDepsCheckCmd())
	return []*cobra.Command{cmd}
}

// depsCmdEnv resolves the config and the security directory.
func depsCmdEnv(cmd *cobra.Command) (config.Config, string, string, error) {
	configPath, _ := cmd.Flags().GetString("config")
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return config.Config{}, "", "", err
	}
	resolved, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return config.Config{}, "", "", err
	}
	return cfg, resolved, secposture.LayoutFor(resolved).Dir, nil
}

func newSecurityDepsStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the install gate's state: component, online checks, disclosure, index and cache",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, resolved, dir, err := depsCmdEnv(cmd)
			if err != nil {
				return err
			}
			active := securitySelected(componentSnapshotForConfig(cfg), securityDepsComponent)
			// Read the floors and the managed pull in force, as the daemon
			// does (P-051): the status shows the floored online setting.
			configPath, _ := cmd.Flags().GetString("config")
			bindDepsFloorsForCLI(cmd.Context(), cfg, configPath)
			writeDepsStatus(cmd.Context(), cmd.OutOrStdout(), cfg, resolved, dir, active)
			return nil
		},
	}
}

// writeDepsStatus renders the status.
func writeDepsStatus(ctx context.Context, w io.Writer, cfg config.Config, resolved, dir string, active bool) {
	state := "active"
	if !active {
		state = "not active (Settings > Components)"
	}
	fmt.Fprintf(w, "component security.deps: %s\n", state)
	online := "on"
	if !depsInForce(cfg.Security).Online {
		online = "off (offline lists only)"
	}
	d := readDepsDisclosure(dir)
	shown := "not shown yet: no online query is sent until it is (observer security deps disclosure)"
	if d.Shown() {
		shown = "shown " + d.ShownAt.Local().Format(time.RFC3339) + " (" + d.Surface + ")"
	}
	fmt.Fprintf(w, "online checks: %s; disclosure %s\n", online, shown)
	fmt.Fprintf(w, "install-gate wait: %d ms; minimum package age: %d h\n", cfg.Security.Deps.InstallWaitMS, cfg.Security.Deps.MinPackageAgeH)
	fmt.Fprintln(w, depsIndexDownloadLine(cfg.Security.Deps))
	store := depsContentStore(resolved)
	for _, k := range depsFeedKinds {
		st, err := store.State(k.kind)
		switch {
		case err != nil:
			fmt.Fprintf(w, "index %s: unreadable state\n", k.kind)
		case st.Accepted == nil && k.optional:
			fmt.Fprintf(w, "index %s: not installed (hijacked versions are not checked offline until it is)\n", k.kind)
		case st.Accepted == nil:
			fmt.Fprintf(w, "index %s: not installed (verdicts read unknown until it is)\n", k.kind)
		default:
			fresh := "unknown"
			if l, err := store.Load(k.kind, depsTrust(), depsAdvisoryFloor(cfg.Security)); err == nil {
				fresh = string(l.Freshness)
			}
			fmt.Fprintf(w, "index %s: version %d, epoch %d, issued %s, %s\n", k.kind, st.Accepted.ManifestVersion, st.Accepted.Epoch, st.IssuedAt, fresh)
		}
		if st.LastFailure != "" {
			fmt.Fprintf(w, "  last refresh failed (%s) at %s; the last verified index stays\n", st.LastFailure, st.LastFailureAt)
		}
	}
	// A managed node's index comes from its org mirror (lane SEC-E4): what
	// the last fetch did, with the data's freshness (never clean on its
	// own).
	if fetched := readMirrorFetch(store); len(fetched) > 0 {
		var kinds []content.Kind
		for k := range fetched {
			kinds = append(kinds, content.Kind(k))
		}
		for _, line := range depsMirrorLines(store, depsTrust(), depsAdvisoryFloor(cfg.Security), kinds) {
			fmt.Fprintln(w, "org mirror "+line)
		}
	}
	if database, err := openDepsDB(ctx, cfg); err == nil {
		defer func() { _ = database.Close() }()
		if n, newest, err := database.st.SecPkgCacheStats(ctx); err == nil {
			age := "never"
			if !newest.IsZero() {
				age = time.Since(newest).Round(time.Minute).String() + " ago"
			}
			fmt.Fprintf(w, "online answers cached: %d; last online refresh: %s\n", n, age)
		}
	}
}

func newSecurityDepsDisclosureCmd() *cobra.Command {
	var accept bool
	cmd := &cobra.Command{
		Use:   "disclosure",
		Short: "Show what the online package checks send, and turn them on when you say yes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _, dir, err := depsCmdEnv(cmd)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, secfeed.DisclosureText)
			if readDepsDisclosure(dir).Shown() {
				fmt.Fprintln(out, "\nAlready accepted; online package checks are on while security.deps.online is true.")
				return nil
			}
			yes := accept
			if !yes && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Fprint(out, "\nTurn online package checks on? [y/N] ")
				yes = depsReadYes(cmd.InOrStdin())
			}
			if !yes {
				fmt.Fprintln(out, "\nNothing recorded. To accept, type `observer security deps disclosure` in your own terminal and answer yes, or re-run with --accept"+orOnDashboard("Code security page")+".")
				return nil
			}
			if _, err := recordDepsDisclosure(dir, "cli", time.Now()); err != nil {
				return err
			}
			fmt.Fprintln(out, "\nRecorded. Online package checks are on (turn them off with security.deps.online = false).")
			return nil
		},
	}
	cmd.Flags().BoolVar(&accept, "accept", false, "record that you read the disclosure and turn online checks on")
	return cmd
}

// depsReadYes reads one answer line: only y or yes counts.
func depsReadYes(r io.Reader) bool {
	line, _ := bufio.NewReader(io.LimitReader(r, 64)).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

func newSecurityDepsImportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "import <dir>",
		Short: "Install a signed package index from a directory (content channel layout; offline)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, resolved, _, err := depsCmdEnv(cmd)
			if err != nil {
				return err
			}
			n, err := depsImportDir(cfg, resolved, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "installed %d index kind(s)\n", n)
			return nil
		},
	}
}

// depsImportDir is `security deps import <dir>`: with security.deps active,
// it installs every signed index kind under dir. The dashboard's POST
// /api/security/deps/import calls it too.
func depsImportDir(cfg config.Config, resolved, dir string) (int, error) {
	if !securitySelected(componentSnapshotForConfig(cfg), securityDepsComponent) {
		return 0, errors.New("security.deps is not active (Settings > Components)")
	}
	return importDepsIndex(dir, depsContentStore(resolved))
}

// importDepsIndex installs every index kind found under src.
func importDepsIndex(src string, dst contentchan.Store) (int, error) {
	n := 0
	var errs []error
	for _, k := range depsFeedKinds {
		dir := filepath.Join(src, string(k.kind))
		env, err := readDepsFile(filepath.Join(dir, contentchan.ManifestFile), content.MaxEnvelopeBytes)
		if err != nil {
			continue
		}
		data, err := readDepsFile(filepath.Join(dir, k.name), secfeed.MaxIndexBytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k.kind, err))
			continue
		}
		if _, err := dst.Install(k.kind, env, map[string][]byte{k.name: data}, depsTrust()); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k.kind, err))
			continue
		}
		n++
	}
	if n == 0 && len(errs) == 0 {
		return 0, fmt.Errorf("no index kind found under %s", src)
	}
	return n, errors.Join(errs...)
}

func newSecurityDepsCheckCmd() *cobra.Command {
	var ask, asJSON bool
	cmd := &cobra.Command{
		Use:   "check <command>",
		Short: "Check one install command as the hook would, and list the exact version's known vulnerabilities (nothing is installed; nothing is sent unless --online)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, resolved, _, err := depsCmdEnv(cmd)
			if err != nil {
				return err
			}
			wd, _ := os.Getwd()
			rep := depsCheckCommand(cmd.Context(), resolved, args[0], wd, ask)
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			writeDepsCheck(cmd.OutOrStdout(), rep)
			return nil
		},
	}
	cmd.Flags().BoolVar(&ask, "online", false, "ask the online check (through the daemon, with online checks on) for the names it may see")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit JSON")
	return cmd
}

// depsCheckNextWords is the CLI's wording of a check's next step.
var depsCheckNextWords = map[string]string{
	secfeed.NextCheckOnline:  "run again with --online to ask the online check",
	secfeed.NextTurnOnOnline: "online checks are off, or their disclosure is not accepted yet: observer security deps disclosure",
	secfeed.NextPickFolder:   "run it from the project folder",
	secfeed.NextSetUp:        "set up package checks: observer security deps status",
	secfeed.NextPrivateNames: "private names stay offline: see docs/package-checks.md",
	depsVulnsNextSetup:       "accept the vulnerability database: observer security scan db accept",
}

// writeDepsCheck prints a dry-run check, one package per line, as plain
// sentences with the next step and the version's known vulnerabilities.
func writeDepsCheck(w io.Writer, rep depsCheckReport) {
	if rep.NoInstall {
		fmt.Fprintln(w, "no package install in that command")
		return
	}
	for _, c := range rep.Checks {
		name := c.Name
		if c.Version != "" {
			name += " " + c.Version
		}
		fmt.Fprintf(w, "%s %s: %s (%s)\n", c.Ecosystem, name, c.Text, c.Verdict)
		if n := depsCheckNextWords[c.Next]; n != "" {
			fmt.Fprintf(w, "  next: %s\n", n)
		}
		if c.ProvenanceText != "" {
			fmt.Fprintf(w, "  provenance: %s\n", c.ProvenanceText)
		}
		if c.Vulns != nil {
			fmt.Fprintf(w, "  vulnerabilities: %s\n", c.Vulns.Text)
			for _, v := range c.Vulns.List {
				line := "    " + v.ID
				if v.Severity != "" {
					line += " (" + strings.ToLower(v.Severity) + ")"
				}
				if v.FixedIn != "" {
					line += ", fixed in " + v.FixedIn
				} else {
					line += ", no fixed version named"
				}
				if v.Summary != "" {
					line += ": " + v.Summary
				}
				fmt.Fprintln(w, line)
			}
			if n := depsCheckNextWords[c.Vulns.Next]; n != "" {
				fmt.Fprintf(w, "  next: %s\n", n)
			}
		}
	}
	if rep.CustomRegistry {
		fmt.Fprintln(w, "the command names a custom registry or index (S-745)")
	}
}

// depsCheckRow is one package's verdict in a dry-run check: the version
// asked for, the plain sentence (secfeed.CheckSentence) and the next step
// that completes an incomplete check (secfeed.CheckNext), the known
// vulnerabilities of that exact version in the local database (Vulns,
// display only), and Provenance, the state the last online check of that
// version recorded (lane S8; "" when none is cached), ProvenanceText its
// one sentence.
type depsCheckRow struct {
	Ecosystem      string     `json:"ecosystem"`
	Name           string     `json:"name"`
	Version        string     `json:"version,omitempty"`
	Verdict        string     `json:"verdict"`
	Reason         string     `json:"reason"`
	Text           string     `json:"text"`
	Next           string     `json:"next,omitempty"`
	Provenance     string     `json:"provenance,omitempty"`
	ProvenanceText string     `json:"provenance_text,omitempty"`
	Vulns          *depsVulns `json:"vulns,omitempty"`
}

// depsCheckReport is what `security deps check` found. Online reports that
// online checks answer (on, served, and their disclosure accepted), Asked
// that this run asked them for the names it could send.
type depsCheckReport struct {
	NoInstall      bool           `json:"no_install"`
	Checks         []depsCheckRow `json:"checks"`
	CustomRegistry bool           `json:"custom_registry"`
	Online         bool           `json:"online"`
	Asked          bool           `json:"asked,omitempty"`
}

// depsCheckOnlineWait is how long a dry run's online ask waits: a person
// asked for it, so longer than the hook's wait; a lookup still running
// after it reads "did not answer in time" and lands in the cache.
const depsCheckOnlineWait = 8 * time.Second

// depsCheckCommand is `security deps check <command>` run from wd: the
// command's installs checked as the hook checks them (the installed index,
// the online answers the daemon cached with their provenance, lane S8, and
// the hook's minimum age), nothing installed. With ask, the names the
// online check may see (the same private-name rules as the hook; the daemon
// classifies again before anything is sent) are asked through the daemon,
// as the hook asks; without it nothing is sent. Each row then gets the
// known vulnerabilities of its exact version from the local database. The
// dashboard's GET /api/security/deps/check calls it too.
func depsCheckCommand(ctx context.Context, resolved, command, wd string, ask bool) depsCheckReport {
	rep := depsCheckReport{Checks: []depsCheckRow{}}
	in := secfeed.ParseInstalls(&policy.Event{Kind: policy.KindShellExec, Target: command})
	if len(in.Specs) == 0 {
		rep.NoInstall = true
		return rep
	}
	dir := secposture.LayoutFor(resolved).Dir
	set := readDepsHookSettings(dir)
	// Online checks answer only once they are on, served, and their
	// disclosure was accepted (the daemon sends nothing before that), so
	// only then is "Check online" a step that completes a check.
	online := set.Ask && readDepsDisclosure(dir).Shown()
	rep.Online = online
	ix, fresh := loadInstallIndexCachedFloor(depsContentStore(resolved), depsTrust(), set.maxAge())
	ev := &policy.Event{Kind: policy.KindShellExec, Target: command, Cwd: wd}
	scope := hookDepsScope(hookctx.InstallRequest{ProjectRoot: hookRootOf(wd), Event: ev}, os.Environ())
	pub, conf := depsClassifiers(scope)
	now := time.Now()
	// answered holds the names an online answer was found for.
	answered := map[string]bool{}
	answerKey := func(eco, name, version string) string {
		return eco + " " + secfeed.Normalize(secfeed.Ecosystem(eco), name) + " " + version
	}
	var cache secfeed.CacheLookup
	if b, err := readDepsFile(filepath.Join(dir, depsCacheFile), secfeed.MaxCacheFileBytes); err == nil {
		if c, err := secfeed.DecodeCacheFile(b, now); err == nil {
			cache = func(eco secfeed.Ecosystem, name, version string) (secfeed.OnlineAnswer, bool) {
				a, ok := c.Lookup(eco, name, version)
				if ok && a.Status != secfeed.OnlineFailed {
					answered[answerKey(string(eco), name, version)] = true
				}
				return a, ok
			}
		}
	}
	var asker secfeed.Asker
	if ask && online && pub != nil {
		if ep, err := secask.Endpoint(dir); err == nil {
			rep.Asked = true
			asker = func(ctx context.Context, specs []secfeed.InstallSpec) ([]secfeed.OnlineAnswer, error) {
				as, err := depsAskOrOffline(secask.Ask(ctx, ep, scope, specs, depsCheckOnlineWait))(specs)
				for _, a := range as {
					if a.Status == secfeed.OnlineAnswered || a.Status == secfeed.OnlineNotFound {
						answered[answerKey(string(a.Eco), a.Name, a.Version)] = true
					}
				}
				return as, err
			}
		}
	}
	for _, c := range secfeed.Gate(ctx, secfeed.GateInput{Specs: in.Specs, Index: ix, IndexFreshness: fresh, Public: pub, Configured: conf, Cache: cache, Ask: asker, MinAge: set.minAge(), Now: now}) {
		v := string(c.Verdict)
		if v == "" {
			v = "not checked"
		}
		text, next := secfeed.CheckSentence(c), secfeed.CheckNext(c, online)
		if c.Reason == secfeed.ReasonPopular && secfeed.AskPopular(ix, c.Version) && !c.Private &&
			!answered[answerKey(c.Ecosystem, c.Name, c.Version)] {
			text, next = secfeed.PopularNotAsked(pub != nil, online)
		}
		rep.Checks = append(rep.Checks, depsCheckRow{
			Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Verdict: v, Reason: c.Reason,
			Text: text, Next: next,
			Provenance: string(c.Provenance), ProvenanceText: secfeed.ProvenanceWords(c),
		})
	}
	depsAddVulns(ctx, resolved, rep.Checks)
	rep.CustomRegistry = in.CustomRegistry
	return rep
}

// depsDB is a store handle for the CLI.
type depsDB struct {
	st    *store.Store
	close func()
}

func (d depsDB) Close() error { d.close(); return nil }

func openDepsDB(ctx context.Context, cfg config.Config) (depsDB, error) {
	database, err := db.Open(ctx, db.Options{Path: cfg.Observer.DBPath})
	if err != nil {
		return depsDB{}, err
	}
	return depsDB{st: store.New(database), close: func() { _ = database.Close() }}, nil
}
