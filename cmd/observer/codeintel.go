//go:build !sbo_omit_codeintel

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/archive"
	"github.com/marmutapp/superbased-observer/internal/codeintel"
	"github.com/marmutapp/superbased-observer/internal/codeintel/index"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/git"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// newIndexCmd is the explicit code-intelligence indexing surface
// (docs/codeintel/project-lifecycle.md §5b.2). `observer index <path>`
// is consent-given by definition, so it bypasses the auto_index_limit
// gate. Subcommands: status, delete.
func newIndexCmd() *cobra.Command {
	var (
		configPath string
		all        bool
		rescan     bool
	)
	cmd := &cobra.Command{
		Use:   "index [path]",
		Short: "Index a project's source tree for code intelligence",
		Long: "Walks a project's source tree, extracts symbols + spans, and persists\n" +
			"them to the local code-intelligence index. Read-only on your repo. An\n" +
			"explicit `observer index <path>` is treated as consent, so it indexes\n" +
			"even a large project the auto-indexer would have gated.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			st := store.New(database)
			if !cfg.CodeIntel.Enabled {
				fmt.Fprintln(cmd.OutOrStdout(), codeIntelOffMessage)
				return nil
			}
			ix := index.New(codeIntelIndexOptions(cfg, st))

			projects, err := indexTargets(cmd, st, args, all)
			if err != nil {
				return err
			}
			for _, project := range projects {
				if index.IsIgnored(project, cfg.CodeIntel.IgnorePaths) {
					fmt.Fprintf(cmd.OutOrStdout(),
						"note: %s is in [codeintel].ignore_paths - indexing anyway because this is an explicit request; remove it there to stop auto-index.\n",
						project)
				}
				if rescan {
					if err := st.CodeIntelDeleteProject(cmd.Context(), project); err != nil {
						return err
					}
				}
				rep, err := ix.IndexProject(cmd.Context(), project, true)
				if err != nil {
					return fmt.Errorf("index %q: %w", project, err)
				}
				printIndexReport(cmd, rep)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&all, "all", false, "Index every project already known to the index")
	cmd.Flags().BoolVar(&rescan, "rescan", false, "Delete the project's index first, then re-index from scratch")

	cmd.AddCommand(newIndexStatusCmd())
	cmd.AddCommand(newIndexDeleteCmd())
	cmd.AddCommand(newIndexIgnoreCmd())
	return cmd
}

// newIndexIgnoreCmd is `observer index ignore <path>`: the one-command way
// to un-index a folder AND keep it out. It removes the code-intelligence
// index for the path and every project nested under it, then prints the
// exact [codeintel].ignore_paths line to add so `observer start` never
// re-adopts it. It deliberately does NOT edit config.toml itself — the
// sanctioned writer round-trips the file and would drop your comments —
// so it shows the line to paste instead.
func newIndexIgnoreCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "ignore <path>",
		Short: "Un-index a folder and show how to keep it out for good",
		Long: "Removes the code-intelligence index for <path> and everything nested\n" +
			"under it, then prints the `[codeintel].ignore_paths` line to add so\n" +
			"`observer start` never re-indexes it. Paste the shown line into\n" +
			"~/.observer/config.toml (this command does not edit it for you, to\n" +
			"avoid rewriting your file).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			res, err := codeIntelIgnore(cmd.Context(), cfg, store.New(database), resolveProjectRoot(args[0]), configPath)
			if err != nil {
				return err
			}
			root, deleted, w := res.Root, res.Deleted, cmd.OutOrStdout()
			if len(deleted) == 0 {
				fmt.Fprintf(w, "no indexed projects at or under %s\n", root)
			} else {
				for _, p := range deleted {
					fmt.Fprintf(w, "deleted index for %s\n", p)
				}
				fmt.Fprintf(w, "removed %d project(s) under %s\n", len(deleted), root)
			}

			if res.AlreadyIgnored {
				fmt.Fprintf(w, "\n%s is already covered by [codeintel].ignore_paths - nothing to add.\n", root)
				return nil
			}
			fmt.Fprintf(w, "\nto keep it out, add this under [codeintel] in %s:\n    %s\n", res.ConfigFile, res.IgnoreLine)
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml")
	return cmd
}

// codeIntelIgnoreResult is what `index ignore` did (and POST
// /api/codeintel/index/ignore answers).
type codeIntelIgnoreResult struct {
	Root    string   `json:"root"`
	Deleted []string `json:"deleted"`
	// AlreadyIgnored: [codeintel].ignore_paths already covers Root.
	AlreadyIgnored bool `json:"already_ignored"`
	// IgnoreLine is the ignore_paths line to add under [codeintel] in
	// ConfigFile ("" when AlreadyIgnored).
	IgnoreLine string `json:"ignore_line,omitempty"`
	ConfigFile string `json:"config_file"`
}

// codeIntelIgnore removes the index for root and everything nested under it,
// and works out the ignore_paths line that keeps it out. It edits no config.
func codeIntelIgnore(ctx context.Context, cfg config.Config, st *store.Store, root, configPath string) (codeIntelIgnoreResult, error) {
	res := codeIntelIgnoreResult{Root: root, ConfigFile: configPathOrDefault(configPath)}
	deleted, err := st.CodeIntelDeleteProjectsUnder(ctx, root)
	if err != nil {
		return res, err
	}
	res.Deleted = append([]string{}, deleted...)
	if index.IsIgnored(root, cfg.CodeIntel.IgnorePaths) {
		res.AlreadyIgnored = true
		return res, nil
	}
	paths := make([]string, 0, len(cfg.CodeIntel.IgnorePaths)+1)
	paths = append(paths, cfg.CodeIntel.IgnorePaths...)
	paths = append(paths, root)
	res.IgnoreLine = "ignore_paths = " + tomlStringList(paths)
	return res, nil
}

// configPathOrDefault names the config file for display, falling back to
// the default location when no --config was given.
func configPathOrDefault(p string) string {
	if p != "" {
		return p
	}
	return "~/.observer/config.toml"
}

// tomlStringList renders paths as a TOML array literal (["a", "b"]) for
// the copy-paste hint. %q escaping is compatible with TOML basic strings.
func tomlStringList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// indexTargets resolves which project roots to index: --all uses every
// known project; otherwise the path arg (or cwd) resolved to its git
// root.
func indexTargets(cmd *cobra.Command, st *store.Store, args []string, all bool) ([]string, error) {
	if all {
		return st.CodeIntelListProjects(cmd.Context())
	}
	dir := "."
	if len(args) == 1 {
		dir = args[0]
	}
	root := resolveProjectRoot(dir)
	return []string{root}, nil
}

func newIndexStatusCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show per-project index state (indexed / stale / pending / needs_consent)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			rep, err := codeIntelIndexStatus(cmd.Context(), store.New(database))
			if err != nil {
				return err
			}
			projects, archived := rep.Projects, rep.archived
			if len(projects) == 0 && len(archived) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no indexed projects - run `observer index <path>`")
				return nil
			}
			if len(projects) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(),
					"no HOT indexed projects - every indexed project is in cold storage")
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "PROJECT\tINDEXED\tSTALE\tPENDING\tNEEDS_CONSENT\tFAILED")
			for _, p := range projects {
				counts := p.Counts
				fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\n", p.Project,
					counts["indexed"], counts["stale"], counts["pending"],
					counts["needs_consent"], counts["failed"])
			}
			for _, m := range archived {
				when := "unknown"
				if m.LastIndexedAt > 0 {
					when = time.Unix(m.LastIndexedAt, 0).UTC().Format("2006-01-02")
				}
				fmt.Fprintf(tw, "%s\tarchived\t-\t-\t-\t-\t(last indexed %s, %d rows in cold storage)\n",
					m.Project, when, m.RowsArchived)
			}
			if len(archived) > 0 {
				fmt.Fprintln(tw, "\nrestore an archived project with `observer archive rehydrate <path>`")
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml")
	return cmd
}

// codeIntelIndexProject is one hot project of `index status`.
type codeIntelIndexProject struct {
	Project string         `json:"project"`
	Counts  map[string]int `json:"counts"`
}

// codeIntelArchivedProject is one project in cold storage.
type codeIntelArchivedProject struct {
	Project       string `json:"project"`
	LastIndexedAt int64  `json:"last_indexed_at"`
	RowsArchived  int64  `json:"rows_archived"`
}

// codeIntelIndexStatusReport is `index status` (and GET
// /api/codeintel/index/status).
type codeIntelIndexStatusReport struct {
	Projects []codeIntelIndexProject    `json:"projects"`
	Archived []codeIntelArchivedProject `json:"archived"`
	archived []archive.Marker
}

// codeIntelIndexStatus reads the per-project index state. Corpus archival
// P2.3: an archived project has ZERO rows in codeintel_files, so it vanishes
// from the hot list entirely - and if every project is archived, a surface
// would tell an operator to index repositories that are already indexed and
// sitting in cold storage. The marker table is the only thing that can say
// otherwise, and it costs one indexed read.
func codeIntelIndexStatus(ctx context.Context, st *store.Store) (codeIntelIndexStatusReport, error) {
	rep := codeIntelIndexStatusReport{Projects: []codeIntelIndexProject{}, Archived: []codeIntelArchivedProject{}}
	projects, err := st.CodeIntelListProjects(ctx)
	if err != nil {
		return rep, err
	}
	archived, err := st.CodeIntelArchivedProjects(ctx, 0)
	if err != nil {
		return rep, err
	}
	for _, p := range projects {
		counts, err := st.CodeIntelProjectStatus(ctx, p)
		if err != nil {
			return rep, err
		}
		rep.Projects = append(rep.Projects, codeIntelIndexProject{Project: p, Counts: counts})
	}
	rep.archived = archived
	for _, m := range archived {
		rep.Archived = append(rep.Archived, codeIntelArchivedProject{Project: m.Project, LastIndexedAt: m.LastIndexedAt, RowsArchived: m.RowsArchived})
	}
	return rep, nil
}

// codeIntelIndexDelete is `index delete [--recursive]` (and POST
// /api/codeintel/index/delete): it returns the project keys whose index it
// removed (empty when --recursive found none).
func codeIntelIndexDelete(ctx context.Context, st *store.Store, project string, recursive bool) ([]string, error) {
	if recursive {
		deleted, err := st.CodeIntelDeleteProjectsUnder(ctx, project)
		if err != nil {
			return nil, err
		}
		return append([]string{}, deleted...), nil
	}
	if err := st.CodeIntelDeleteProject(ctx, project); err != nil {
		return nil, err
	}
	return []string{project}, nil
}

func newIndexDeleteCmd() *cobra.Command {
	var (
		configPath string
		recursive  bool
	)
	cmd := &cobra.Command{
		Use:   "delete <project-root>",
		Short: "Remove a project's code-intelligence index",
		Long: "Removes the code-intelligence index for a project root.\n\n" +
			"With --recursive, also removes every indexed project nested under\n" +
			"that path - the one-command way to un-index a whole tree you never\n" +
			"meant to index (a folder can hold several nested project keys). Run\n" +
			"`observer index status` first to see what is currently indexed.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			project := resolveProjectRoot(args[0])
			deleted, err := codeIntelIndexDelete(cmd.Context(), store.New(database), project, recursive)
			if err != nil {
				return err
			}
			if !recursive {
				fmt.Fprintf(cmd.OutOrStdout(), "deleted index for %s\n", project)
				return nil
			}
			if len(deleted) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "no indexed projects at or under %s\n", project)
				return nil
			}
			for _, p := range deleted {
				fmt.Fprintf(cmd.OutOrStdout(), "deleted index for %s\n", p)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed %d project(s) under %s\n", len(deleted), project)
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml")
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Also delete every indexed project nested under <project-root>")
	return cmd
}

// newCodeIntelCmd is the `observer codeintel` group — transparency +
// inspection surfaces (docs/codeintel/configuration.md §11.3).
func newCodeIntelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "codeintel",
		Short: "Inspect and query the code-intelligence index",
	}
	cmd.AddCommand(newCodeIntelExplainCmd())
	cmd.AddCommand(newCodeIntelSearchCmd())
	cmd.AddCommand(newCodeIntelRelationCmd(
		"related <file> <symbol>",
		"Semantically related symbols (embedding cosine)",
		codeIntelRelatedFn,
	))
	cmd.AddCommand(newCodeIntelRelationCmd(
		"similar <file> <symbol>",
		"Near-clone candidates for a symbol (MinHash/LSH)",
		codeIntelSimilarFn,
	))
	cmd.AddCommand(newCodeIntelArchitectureCmd())
	cmd.AddCommand(newCodeIntelDeadCodeCmd())
	cmd.AddCommand(newCodeIntelImpactCmd())
	cmd.AddCommand(newCodeIntelQueryCmd())
	cmd.AddCommand(newCodeIntelSurfacesCmd())
	return cmd
}

// newCodeIntelExplainCmd shows the symbols + spans the index found for a
// file and, as a DRY RUN, exactly what aggressive compression WOULD
// collapse — changing nothing. The developer previews before enabling.
func newCodeIntelExplainCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "explain <file>",
		Short: "Show indexed symbols + spans for a file (and what aggressive compression would collapse)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			abs, err := absPath(args[0])
			if err != nil {
				return err
			}
			rep, err := codeIntelExplain(cmd.Context(), store.New(database), abs)
			if err != nil {
				return err
			}

			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s\n", rep.File)
			if !rep.Supported {
				fmt.Fprintln(w, "  (unsupported file extension - not indexed)")
				return nil
			}
			fmt.Fprintf(w, "  language %s · exact-spans %v · collapsible %v\n\n", rep.Language, rep.ExactSpans, rep.Collapsible)
			if len(rep.Symbols) == 0 {
				fmt.Fprintln(w, "  no symbols indexed - run `observer index` on this project first")
				return nil
			}
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "KIND\tNAME\tLINES\tWOULD-COLLAPSE")
			for _, s := range rep.Symbols {
				collapse := "no"
				if s.WouldCollapse {
					collapse = "yes"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Kind, s.Name, s.Lines, collapse)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml")
	return cmd
}

// codeIntelExplainSymbol is one symbol row of `codeintel explain`.
type codeIntelExplainSymbol struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	// Lines is the span as the verb prints it ("12-30", or "12-?" when the
	// backend recorded no end).
	Lines string `json:"lines"`
	// WouldCollapse: aggressive compression would collapse this body.
	WouldCollapse bool `json:"would_collapse"`
}

// codeIntelExplainReport is `codeintel explain` (and GET
// /api/codeintel/explain).
type codeIntelExplainReport struct {
	File string `json:"file"`
	// Supported is false for an extension no parser handles (then the
	// rest is empty).
	Supported   bool                     `json:"supported"`
	Language    string                   `json:"language,omitempty"`
	ExactSpans  bool                     `json:"exact_spans"`
	Collapsible bool                     `json:"collapsible"`
	Symbols     []codeIntelExplainSymbol `json:"symbols"`
}

// codeIntelExplain reads the indexed symbols of the file abs and, as a dry
// run, which bodies aggressive compression would collapse. It changes
// nothing.
func codeIntelExplain(ctx context.Context, st *store.Store, abs string) (codeIntelExplainReport, error) {
	rep := codeIntelExplainReport{File: abs, Symbols: []codeIntelExplainSymbol{}}
	syms, err := codeintel.NewEngine(st).SymbolsInFile(ctx, abs)
	if err != nil {
		return rep, err
	}
	lang, langOK := parse.LanguageForPath(abs)
	if !langOK {
		return rep, nil
	}
	capab := index.DefaultRegistry().Capability(lang)
	rep.Supported, rep.Language = true, string(lang)
	rep.ExactSpans, rep.Collapsible = capab.ExactSpans, capab.CanCollapse()
	for _, s := range syms {
		row := codeIntelExplainSymbol{Kind: s.Kind, Name: s.Name, StartLine: s.StartLine, EndLine: s.EndLine}
		if s.EndLine >= s.StartLine && s.EndLine > 0 {
			row.Lines = fmt.Sprintf("%d-%d", s.StartLine, s.EndLine)
			// Dry run: only an exact-span backend may collapse
			// (ADR-0005); the actual size gate lands with Phase 2.
			row.WouldCollapse = capab.CanCollapse()
		} else {
			row.Lines = fmt.Sprintf("%d-?", s.StartLine)
		}
		rep.Symbols = append(rep.Symbols, row)
	}
	return rep, nil
}

// runCodeIntelOnStart indexes known projects when `observer start`
// boots, gated by [codeintel].enabled + index.on_start + auto mode. It
// is best-effort and NEVER blocks/aborts the daemon: any error is logged
// and swallowed (ADR-0002 — index time only, off the proxy hot path).
// New projects over auto_index_limit are consent-gated (force=false).
//
// T2.4 (2026-08-26 disk/compute remediation plan, P2-H): the whole loop
// is bounded by an aggregate wall-clock deadline
// ([codeintel.index].on_start_timeout_minutes, default 10) so a huge
// discovered project set (historically 384K files across a Windows home
// directory's worth of roots) can't run unbounded on every boot — any
// projects not reached by the deadline are simply left for next start or
// an explicit `observer index`. This is orthogonal to (and doesn't
// weaken) the existing per-project isAutoIndexBlocked home/drive-root
// gate inside index.IndexProject, nor the per-project auto_index_limit
// consent gate below.
//
// T2.3 (P1-F): guarded by the "codeintel-index" dblease so only one
// observer process on this machine runs this pass per boot.
//
// D-307: with the module off (the default) it indexes nothing; notes
// receives the one-line upgrade note for an install that default change
// turned off (printCodeIntelOffUpgradeNote). A nil notes prints nothing.
func runCodeIntelOnStart(ctx context.Context, configPath string, notes io.Writer) {
	cfg, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return
	}
	defer cleanup()
	if !cfg.CodeIntel.Enabled {
		printCodeIntelOffUpgradeNote(ctx, notes, cfg, configPath, store.New(database))
		return
	}
	if !cfg.CodeIntel.Index.OnStart || cfg.CodeIntel.Index.Mode == "manual" {
		return
	}
	logger := newLogger(cfg.Observer.LogLevel)

	release, proceed := acquireMaintenanceLease(cfg, "codeintel-index", logger)
	defer release()
	if !proceed {
		return
	}

	if minutes := cfg.CodeIntel.Index.OnStartTimeoutMinutes; minutes > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(minutes)*time.Minute)
		defer cancel()
	}

	st := store.New(database)

	// Union of already-indexed projects and every project Observer knows
	// about from ingest, so a freshly-observed repo gets picked up.
	known, _ := st.CodeIntelListProjects(ctx)
	roots, _ := st.ProjectRoots(ctx)
	projects := codeIntelStartProjects(known, roots)
	if len(projects) == 0 {
		return
	}

	ix := index.New(codeIntelIndexOptions(cfg, st))
	for _, project := range projects {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				logger.Info("codeintel: index-on-start aggregate deadline reached - remaining projects deferred to next start",
					"timeout_minutes", cfg.CodeIntel.Index.OnStartTimeoutMinutes)
			}
			return
		}
		rep, err := ix.IndexProject(ctx, project, false)
		if err != nil {
			logger.Warn("codeintel: index-on-start failed", "project", project, "err", err)
			continue
		}
		if rep.NeedsConsent {
			logger.Info("codeintel: project awaiting consent (exceeds auto_index_limit)",
				"project", project, "files", rep.Scanned, "limit", cfg.CodeIntel.AutoIndexLimit)
			continue
		}
		if rep.Indexed > 0 {
			logger.Info("codeintel: indexed on start",
				"project", project, "indexed", rep.Indexed, "unchanged", rep.Unchanged)
		}
	}
}

// codeIntelOffMessage is what `observer index` prints when the module is
// off: the shared codeintel.DisabledNote, so the CLI, MCP and doctor say
// the same thing.
const codeIntelOffMessage = "observer index: " + codeintel.DisabledNote

// codeIntelOffUpgradeNote is the one line `observer start` prints for an
// install that D-307 (code intelligence off by default, 2026-10-05) turned
// off on upgrade: the config never set [codeintel].enabled, so it used to
// inherit "on", and an index already exists, so indexing really did run
// before. Every other install gets "": an explicit choice either way is
// untouched by the default change, and a fresh install (no index yet) has
// nothing to be told. The rows are evaluated top-down.
func codeIntelOffUpgradeNote(enabled, enabledDefined bool, indexedProjects int) string {
	switch {
	case enabled:
		return ""
	case enabledDefined:
		return ""
	case indexedProjects <= 0:
		return ""
	}
	return fmt.Sprintf("note: code intelligence is now off by default and this config never set it, so code indexing has stopped "+
		"(the index already built for %d project(s) is kept until [codeintel].retention_days prunes it). "+
		"To keep using it, turn it on in the dashboard under Settings > Intelligence > Code intelligence.",
		indexedProjects)
}

// printCodeIntelOffUpgradeNote gathers the inputs for codeIntelOffUpgradeNote
// and prints the note to w. Best-effort and quiet: any error reading the
// config file or the index means "unknown", and unknown prints nothing.
func printCodeIntelOffUpgradeNote(ctx context.Context, w io.Writer, cfg config.Config, configPath string, st *store.Store) {
	if w == nil || cfg.CodeIntel.Enabled {
		return
	}
	path, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return
	}
	defined, err := config.FileDefinesKey(path, "codeintel", "enabled")
	if err != nil {
		return
	}
	if defined {
		return
	}
	projects, err := st.CodeIntelListProjects(ctx)
	if err != nil {
		return
	}
	if note := codeIntelOffUpgradeNote(cfg.CodeIntel.Enabled, defined, len(projects)); note != "" {
		fmt.Fprintln(w, note)
	}
}

// codeIntelIndexOptions maps [codeintel] config onto the indexer's
// Options at the boundary (the index package never imports config).
func codeIntelIndexOptions(cfg config.Config, st *store.Store) index.Options {
	langs := make([]codeintel.Language, 0, len(cfg.CodeIntel.Languages))
	for _, l := range cfg.CodeIntel.Languages {
		langs = append(langs, codeintel.Language(l))
	}
	return index.Options{
		Store:          st,
		Registry:       index.DefaultRegistry(),
		Languages:      langs,
		MaxFileBytes:   cfg.CodeIntel.MaxFileBytes,
		AutoIndexLimit: cfg.CodeIntel.AutoIndexLimit,
		IgnoreRoots:    cfg.CodeIntel.IgnorePaths,
		// Complexity is counted only for the Projects page's Quality tab
		// (docs/projects-page.md "Quality metrics"): it costs a second
		// tree-sitter query pass per file.
		CountComplexity: cfg.Projects.QualityMetrics,
	}
}

func printIndexReport(cmd *cobra.Command, rep index.Report) {
	w := cmd.OutOrStdout()
	if rep.Ignored {
		fmt.Fprintf(w, "%s\n  skipped - in [codeintel].ignore_paths\n", rep.Project)
		return
	}
	if rep.NeedsConsent {
		fmt.Fprintf(w, "%s\n  %d files exceed auto_index_limit - run `observer index %s` to consent (already done if you see this from an explicit run).\n",
			rep.Project, rep.Scanned, rep.Project)
		return
	}
	derived := "rebuilt"
	if rep.DerivedSkipped {
		derived = "unchanged (skipped)"
	}
	fmt.Fprintf(w, "%s\n  scanned %d · indexed %d · unchanged %d · skipped %d · failed %d\n  search index: %s\n",
		rep.Project, rep.Scanned, rep.Indexed, rep.Unchanged, rep.Skipped, rep.Failed, derived)
}

// codeIntelStartProjects is the index-on-start project list: the union of
// already-indexed projects and every observed project root, deduplicated,
// in order. A root that is not rooted on this host (git.HostRooted: FU-193's
// "Xcode (project unknown)", a placeholder) is skipped, so the indexer never
// walks a folder relative to the daemon's working directory (audit row 8).
func codeIntelStartProjects(known, roots []string) []string {
	seen := map[string]struct{}{}
	var projects []string
	for _, p := range slices.Concat(known, roots) {
		if p == "" || !git.HostRooted(p) {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		projects = append(projects, p)
	}
	return projects
}
