package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	adapterdefaults "github.com/marmutapp/superbased-observer/internal/adapter/defaults"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/config/migrate"
)

// newConfigCmd is the `observer config` group (P3.3): a generic
// dotted-key setter over the global config.toml and repo-local
// project override files. Same write owner as the dashboard
// (config.WriteToml's .bak + atomic-rename path); global writes poke
// a running daemon so hot-reloadable consumers (the compression
// profile router) re-read immediately, and project-file writes apply
// to new sessions automatically via the daemon's mtime cache.
func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Read and edit observer configuration from the command line",
	}
	cmd.AddCommand(newConfigSetCmd())
	cmd.AddCommand(newConfigGetCmd())
	cmd.AddCommand(newConfigListCmd())
	cmd.AddCommand(newConfigProposalsCmd())
	cmd.AddCommand(newConfigMigrateCmd())
	cmd.AddCommand(newConfigAdoptDefaultsCmd())
	return cmd
}

// newConfigMigrateCmd exposes the config auto-migration rail
// (internal/config/migrate) as an explicit command. It renames
// deprecated keys onto their new homes and drops removed ones in
// place, preserving comments and untouched sections, and stamps a
// [observer] config_version. The same migration runs automatically on
// `observer start`; this command is for manual/CI runs and dry-runs.
func newConfigMigrateCmd() *cobra.Command {
	var (
		configPath string
		dryRun     bool
	)
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Rewrite config.toml to the current schema (rename deprecated keys, preserving comments)",
		Long: "Surgically renames deprecated config keys to their current names\n" +
			"(preserving your values, comments, and every untouched line), drops\n" +
			"keys that no longer exist, and stamps [observer] config_version.\n\n" +
			"A backup is written to config.toml.bak before any change. Pristine or\n" +
			"already-current files are left untouched. This same migration runs\n" +
			"automatically on `observer start`.\n\n" +
			"  observer config migrate            # migrate the global config.toml\n" +
			"  observer config migrate --dry-run  # show what would change, write nothing",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath, err := config.ResolveGlobalPath(configPath)
			if err != nil {
				return fmt.Errorf("resolve config path: %w", err)
			}
			out := cmd.OutOrStdout()

			res, exists, err := configMigrate(resolvedPath, dryRun)
			if err != nil {
				return err
			}
			if !exists {
				fmt.Fprintf(out, "no config file at %s - nothing to migrate\n", resolvedPath)
				return nil
			}
			printMigrateReport(out, resolvedPath, res, dryRun)
			if dryRun {
				return nil
			}
			if res.Migrated {
				if pokeReload() {
					fmt.Fprintln(out, "daemon reloaded - new settings apply to new sessions now")
				} else {
					fmt.Fprintln(out, "no running daemon detected - applies on next start")
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show what would change without writing")
	return cmd
}

// configMigrate migrates the config file at path (resolved), or with dryRun
// reports what it would change and writes nothing: `config migrate` and
// Settings > Health's config file card (GET/POST /api/config/migrate).
// exists is false when a dry run finds no file.
func configMigrate(path string, dryRun bool) (res migrate.Result, exists bool, err error) {
	if !dryRun {
		res, err = config.MigrateFile(path)
		return res, true, err
	}
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return migrate.Result{}, false, nil
	}
	if err != nil {
		return migrate.Result{}, true, fmt.Errorf("read %s: %w", path, err)
	}
	res, err = config.MigrateText(string(body))
	return res, true, err
}

// printMigrateReport renders a migrate.Result to the user.
func printMigrateReport(out io.Writer, path string, res migrate.Result, dry bool) {
	switch {
	case res.Skipped:
		fmt.Fprintf(out, "skipped %s: %s\n", path, res.SkipReason)
		return
	case !res.Migrated:
		fmt.Fprintf(out, "%s is already up to date (config_version %d) - no changes\n", path, res.FromVersion)
		return
	}
	verb := "migrated"
	if dry {
		verb = "would migrate"
	}
	fmt.Fprintf(out, "%s %s (config_version %d → %d):\n", verb, path, res.FromVersion, res.ToVersion)
	writeMigrateChanges(out, res.Changes)
	if !dry {
		fmt.Fprintf(out, "backup written to %s.bak\n", path)
	}
}

// reportAutoMigrate writes what the daemon's automatic migration at start
// did: a warning when it failed or skipped the file, nothing when the file
// was current, else the versions, the backup and one line per change.
func reportAutoMigrate(out io.Writer, path string, res migrate.Result, err error) {
	switch {
	case err != nil:
		fmt.Fprintf(out, "WARN config auto-migrate failed for %s: %v (continuing)\n", path, err)
	case res.Skipped:
		fmt.Fprintf(out, "WARN config auto-migrate skipped %s: %s\n", path, res.SkipReason)
	case res.Migrated:
		fmt.Fprintf(out, "migrated config %s (config_version %d → %d); backup at %s.bak\n",
			path, res.FromVersion, res.ToVersion, path)
		writeMigrateChanges(out, res.Changes)
	}
}

// writeMigrateChanges writes one line per applied change, the same words
// for `observer config migrate` and the daemon's automatic migration at
// start (v1.49.2 N9: start used to print only a count, so a removed
// section such as [aggregate_share] went unnamed).
func writeMigrateChanges(out io.Writer, changes []migrate.Change) {
	for _, c := range changes {
		switch c.Kind {
		case "rename":
			fmt.Fprintf(out, "  • %s → %s (%s)\n", c.From, c.To, c.Note)
		case "remove":
			fmt.Fprintf(out, "  • %s removed (%s)\n", c.From, c.Note)
		case "remove-item":
			fmt.Fprintf(out, "  • %s removed from %s (%s)\n", c.Item, c.From, c.Note)
		case "stamp":
			fmt.Fprintf(out, "  • %s\n", c.Note)
		}
	}
}

// newConfigAdoptDefaultsCmd exposes the Invariant #51 drift-hardening
// fix (internal/config.AdoptEnabledAdapters) as an explicit command.
// Config.Default() only seeds [observer.watch] enabled_adapters when
// the key is absent from config.toml — an operator with an explicit
// list carried over from a prior release silently never picks up
// newly-registered default adapters, and their sessions from those
// tools go uncaptured. This command appends exactly the missing names
// to the operator's existing array, preserving order, formatting, and
// comments.
//
// Unlike `config migrate`, dry-run is the DEFAULT here rather than
// opt-in: this command edits a list the operator wrote by hand, so it
// only touches disk when explicitly told to via --write.
func newConfigAdoptDefaultsCmd() *cobra.Command {
	var (
		configPath string
		write      bool
	)
	cmd := &cobra.Command{
		Use:   "adopt-defaults",
		Short: "Add newly-registered default adapters to an explicit enabled_adapters list",
		Long: "Config.Default() only seeds [observer.watch] enabled_adapters when the\n" +
			"key is absent from config.toml. If your config.toml carries an\n" +
			"explicit list from a prior release, newly-added default adapters\n" +
			"never run - sessions from those tools go uncaptured until you add\n" +
			"them by hand. This command does that for you: it appends only the\n" +
			"missing names, leaving your existing order, formatting, and comments\n" +
			"untouched.\n\n" +
			"  observer config adopt-defaults          # preview only, writes nothing\n" +
			"  observer config adopt-defaults --write  # apply the append\n\n" +
			"A backup is written to config.toml.bak before any change. A file with\n" +
			"no explicit enabled_adapters key, or one that already lists every\n" +
			"default, is reported as-is with nothing written.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath, err := config.ResolveGlobalPath(configPath)
			if err != nil {
				return fmt.Errorf("resolve config path: %w", err)
			}
			out := cmd.OutOrStdout()

			defs := adapterdefaults.Adapters()
			names := make([]string, len(defs))
			for i, a := range defs {
				names[i] = a.Name()
			}

			body, readErr := os.ReadFile(resolvedPath)
			fileExists := !os.IsNotExist(readErr)
			if readErr != nil && fileExists {
				return fmt.Errorf("read %s: %w", resolvedPath, readErr)
			}
			if !fileExists {
				fmt.Fprintf(out, "no config file at %s - nothing to adopt\n", resolvedPath)
				return nil
			}

			if !write {
				_, res, err := config.AdoptEnabledAdapters(string(body), names)
				if err != nil {
					return err
				}
				printAdoptReport(out, resolvedPath, res, true)
				return nil
			}

			res, err := config.AdoptEnabledAdaptersFile(resolvedPath, names)
			if err != nil {
				return err
			}
			printAdoptReport(out, resolvedPath, res, false)
			if res.Changed && !res.Skipped {
				// enabled_adapters is read exactly once, at daemon
				// startup (internal/watcher.Watcher's allow list is
				// fixed in New() and never mutated afterward) — it is
				// NOT part of the live /api/config/reload contract,
				// which only re-reads [profiles] and compression
				// parameters for new sessions. Poking reload is still
				// worth doing for any OTHER key a concurrent edit may
				// have touched, but this command must never claim the
				// newly-added adapter(s) are being watched until a
				// real restart happens — that was the exact
				// misleading message this comment replaces.
				pokeReload()
				fmt.Fprintln(out, "config.toml updated. enabled_adapters is read at daemon start - restart the daemon (observer restart) for the newly-added adapter(s) to begin watching; nothing captures from them until then.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&write, "write", false, "Apply the append (default: preview only, writes nothing)")
	return cmd
}

// printAdoptReport renders an config.AdoptResult to the user, mirroring
// printMigrateReport's style and honesty-first posture: every branch
// describes exactly what is true of the file, never implies a change
// that didn't happen.
func printAdoptReport(out io.Writer, path string, res config.AdoptResult, dry bool) {
	switch {
	case !res.HadExplicitList:
		fmt.Fprintf(out, "%s has no explicit enabled_adapters list - nothing to adopt (every default adapter already applies)\n", path)
		return
	case res.Skipped:
		fmt.Fprintf(out, "skipped %s: %s\n", path, res.SkipReason)
		return
	case !res.Changed:
		fmt.Fprintf(out, "%s already lists every default adapter (%d) - no changes\n", path, len(res.Existing))
		return
	}
	verb := "added"
	if dry {
		verb = "would add"
	}
	fmt.Fprintf(out, "%s %d missing default adapter(s) to %s:\n", verb, len(res.Missing), path)
	for _, m := range res.Missing {
		fmt.Fprintf(out, "  • %s\n", m)
	}
	if dry {
		fmt.Fprintln(out, "re-run with --write to apply")
		return
	}
	fmt.Fprintf(out, "backup written to %s.bak\n", path)
}

func newConfigSetCmd() *cobra.Command {
	var (
		configPath  string
		projectRoot string
		dryRun      bool
		yes         bool
	)
	cmd := &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set one config key (dotted TOML path) in config.toml or a project override file",
		Long: "Sets a dotted TOML key, e.g.:\n" +
			"  observer config set compression.conversation.target_ratio 0.7\n" +
			"  observer config set profiles.by_provider.openai codex-variant\n" +
			"  observer config set profiles.by_tool.cline codex-safe\n" +
			"  observer config set --project /path/to/repo compression.conversation.enabled false\n\n" +
			"Without --project the key lands in the global config.toml (the same\n" +
			"atomic write+backup path dashboard saves use) and a running daemon is\n" +
			"poked so profile/assignment changes apply to NEW sessions immediately.\n" +
			"With --project the key lands in <root>/.observer/config.toml - the\n" +
			"repo-local override file, which accepts ONLY profiles.* and\n" +
			"compression.* keys (it is world-authored; daemon-level keys are\n" +
			"refused). Project-file edits need no poke: the daemon notices the\n" +
			"file change on the next session.\n\n" +
			"List values are comma-separated; booleans true/false.\n\n" +
			"Every global write runs the same sanity check the dashboard's Settings\n" +
			"page runs (configschema.CheckKey): credentials are never written from\n" +
			"here, keys another command owns are refused, a setting your\n" +
			"organization pinned or hid on a managed machine is refused, and a\n" +
			"sensitive setting needs --yes. --dry-run prints the diff (credentials\n" +
			"masked) and writes nothing.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, value := args[0], args[1]

			if projectRoot != "" {
				// The project file is planned and applied through the one
				// key-preserving owner the dashboard's per-project profile
				// card also uses; the resolved master config is excluded so
				// a --project pointing at it can never overwrite it.
				master, _ := config.ResolveGlobalPath(configPath)
				edit, err := config.PlanProjectOverlayEdit(config.ProjectOverlayEditRequest{
					Root: projectRoot, Key: key, Value: value, ExcludeFile: master,
				})
				if err != nil {
					return err
				}
				if err := config.ApplyProjectOverlayEdit(edit); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "set %s = %s in %s/%s\n",
					key, value, projectRoot, config.ProjectOverlayFilename)
				fmt.Fprintln(cmd.OutOrStdout(), "applies to this project's NEW sessions automatically (no restart)")
				return nil
			}

			resolvedPath, err := config.ResolveGlobalPath(configPath)
			if err != nil {
				return fmt.Errorf("resolve config path: %w", err)
			}
			cfg, err := config.Load(config.LoadOptions{GlobalPath: resolvedPath})
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			gov, err := configSetGovernance(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			plan, err := planConfigSet(cfg, key, value, gov, yes || dryRun)
			if err != nil {
				return err
			}
			for _, w := range plan.warnings {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+w)
			}
			if dryRun {
				return printConfigSetDryRun(cmd.OutOrStdout(), resolvedPath, plan)
			}
			if err := writeConfigSet(resolvedPath, plan); err != nil {
				return err
			}
			shown := value
			if plan.secretShaped {
				shown = "(hidden)"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "set %s = %s (saved to %s)\n", key, shown, resolvedPath)
			if pokeReload() {
				fmt.Fprintln(cmd.OutOrStdout(), "daemon reloaded - hot-reloadable settings apply to new sessions now")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "no running daemon detected on the dashboard port - applies on next start (or dashboard save)")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().StringVar(&projectRoot, "project", "", "Write to <root>/.observer/config.toml instead of the global config (profiles.* and compression.* keys only)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Run the checks and print the diff without writing")
	cmd.Flags().BoolVar(&yes, "yes", false, "Confirm a sensitive setting (one that changes what Observer captures, shares or exposes)")
	return cmd
}
