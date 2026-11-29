package main

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/applane"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// apps_lane.go is `observer apps lane add|list|remove`: the local app lane
// (hosted AI gateway plan L7, ruling L-172). A lane is an /up/<id> route on
// the daemon's proxy that an app built on this machine points its model
// client at, so its calls are priced exactly, held to the machine's and the
// org's app budgets, limited to the lane's model allow-list and checked by
// AI Apps admission. The lane is off until the user adds one (decision 8 of
// L-174) and loopback only. Enforcement is cooperative: the app holds the
// real provider key and could call the provider directly.
//
// The verbs write [proxy.upstreams] (and [proxy.app_lanes] models) through
// config.EditAppLanes, the writer the dashboard's /api/apps/lanes shares,
// then ask a running daemon to reload (POST /api/config/reload, the
// config-saved hook). The daemon's appLaneReloader (below) installs the new
// lane table and model list live through the one lane-table install seam,
// so an add or remove takes effect without a restart (W1-UPKEEP). The
// restart path stays the fallback: no daemon running, an organization's
// gateway.providers lane table in force, or a build that cannot swap the
// model list live.

func newAppsLaneCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lane",
		Short: "Local app lanes: route an app's model calls through this machine (add, list, remove)",
		Long: "A local app lane is http://127.0.0.1:<proxy port>/up/<id>: point an app's model\n" +
			"client there and its calls are priced exactly, held to your app budgets,\n" +
			"limited to the lane's model list and checked by AI Apps admission.\n\n" +
			"  observer apps lane add openai              a lane to api.openai.com\n" +
			"  observer apps lane add my-llm --upstream http://127.0.0.1:11434\n" +
			"  observer apps lane add openai --models gpt-5-nano,gpt-5-mini\n" +
			"  observer apps lane list\n" +
			"  observer apps lane remove openai\n\n" +
			"The app keeps its own provider key, so the lane enforces only the calls\n" +
			"sent through it. A running daemon serves an added lane, and stops serving a\n" +
			"removed one, without a restart; it falls back to its next start while an\n" +
			"organization's lane table is in force.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newAppsLaneAddCmd(), newAppsLaneListCmd(), newAppsLaneRemoveCmd())
	return cmd
}

// appsLaneAddOptions are `apps lane add`'s flags.
type appsLaneAddOptions struct {
	configPath string
	upstream   string
	models     string
}

func newAppsLaneAddCmd() *cobra.Command {
	var o appsLaneAddOptions
	c := &cobra.Command{
		Use:   "add <id>",
		Short: "Add a local app lane and print the base URL to give your model client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lane, err := addAppLane(o.configPath, args[0], o.upstream, splitModels(o.models))
			if err != nil {
				return err
			}
			printAppLaneAdded(cmd.OutOrStdout(), lane, pokeReload())
			return nil
		},
	}
	c.Flags().StringVar(&o.configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	c.Flags().StringVar(&o.upstream, "upstream", "", "Upstream host root without /v1 (default for openai, anthropic, openrouter, gemini)")
	c.Flags().StringVar(&o.models, "models", "", "Comma-separated model allow-list for this lane ('*' globs; empty keeps every model allowed)")
	return c
}

func newAppsLaneListCmd() *cobra.Command {
	var configPath string
	c := &cobra.Command{
		Use:   "list",
		Short: "List the local app lanes and their client base URLs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := config.ResolveGlobalPath(configPath)
			if err != nil {
				return err
			}
			cfg, err := config.Load(config.LoadOptions{GlobalPath: path})
			if err != nil {
				return err
			}
			printAppLanes(cmd.OutOrStdout(), cfg)
			return nil
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	return c
}

func newAppsLaneRemoveCmd() *cobra.Command {
	var configPath string
	c := &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove a local app lane (and its model list)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := removeAppLane(configPath, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed app lane %q.\n", args[0])
			fmt.Fprintln(cmd.OutOrStdout(), appLaneReloadNote(pokeReload(), "stops serving it"))
			return nil
		},
	}
	c.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	return c
}

// addAppLane writes one lane through the shared rules (applane.ValidateAdd /
// Add.Apply, the dashboard's POST /api/apps/lanes uses the same): upstream
// defaults for a well-known id; models, when given, become the lane's
// allow-list. It returns the lane as listed.
func addAppLane(configPath, id, upstream string, models []string) (applane.Lane, error) {
	add, err := applane.ValidateAdd(id, upstream, models)
	if err != nil {
		return applane.Lane{}, err
	}
	cfg, err := config.EditAppLanes(configPath, func(p *config.ProxyConfig) error {
		return add.Apply(p.Upstreams, p.AgentUpstreams, &p.AppLanes.Models)
	})
	if err != nil {
		return applane.Lane{}, err
	}
	return appLaneOf(cfg, add.ID), nil
}

// removeAppLane deletes one lane and its own model list.
func removeAppLane(configPath, id string) error {
	_, err := config.EditAppLanes(configPath, func(p *config.ProxyConfig) error {
		return applane.Remove(id, p.Upstreams, p.AutoDefaultLane, p.AppLanes.Models)
	})
	return err
}

// appLaneOf returns one lane of cfg as listed.
func appLaneOf(cfg config.Config, id string) applane.Lane {
	for _, l := range applane.List(cfg.Proxy.Upstreams, cfg.Proxy.AppLanes.Models, cfg.Proxy.Port) {
		if l.ID == id {
			return l
		}
	}
	return applane.Lane{ID: id}
}

func splitModels(s string) []string {
	var out []string
	for _, m := range strings.Split(s, ",") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}

// appLaneReloadNote says which path a lane change takes: the running daemon
// reloaded (the change is live unless an organization's lane table is in
// force), or no running daemon answered (the change applies at the next
// start, the restart path).
func appLaneReloadNote(reloaded bool, verb string) string {
	if reloaded {
		return "The running daemon reloaded its lane table and " + verb + " now (while an organization's\n" +
			"lane table is in force, at the daemon's next start instead)."
	}
	return "No running daemon answered the reload: a daemon " + verb + " after its next start."
}

func printAppLaneAdded(w io.Writer, l applane.Lane, reloaded bool) {
	fmt.Fprintf(w, "Added app lane %q -> %s\n\n", l.ID, l.Upstream)
	fmt.Fprintf(w, "Point your %s client at:\n  %s\n\n", l.Kind, l.ClientBaseURL)
	if len(l.Models) > 0 {
		fmt.Fprintf(w, "Models allowed: %s\n", strings.Join(l.Models, ", "))
	}
	fmt.Fprintln(w, "Send X-Superbased-User and X-Superbased-Service (the superbased SDK helpers do)")
	fmt.Fprintln(w, "so your app budgets bind per user and per service.")
	fmt.Fprintln(w, "The app keeps its provider key: the lane enforces only the calls sent through it.")
	fmt.Fprintln(w, appLaneReloadNote(reloaded, "serves the lane"))
}

// appLaneReloader is the daemon's lane hot add and remove (W1-UPKEEP): on a
// config save it re-reads [proxy.upstreams], auto_default_lane and
// [proxy.app_lanes] models, asks applane.PlanReload what may change live and
// in which order, and installs the steps. Lanes go through the one
// lane-table install seam (gatewayProvidersHandle.Apply, the only caller of
// Proxy.SetLaneTable); the model list through the proxy's own swap. One per
// daemon; Reload is serialized.
type appLaneReloader struct {
	configPath string
	logger     *slog.Logger
	// orgTableInForce reports an organization's gateway.providers table
	// installed (accepted and not inert); nil means none can be.
	orgTableInForce func() bool
	// liveLanes reads the live lane table; nil means no live table (the
	// restart path).
	liveLanes func() (map[string]string, string)
	// applyLanes installs a lane table all-or-nothing.
	applyLanes func(map[string]string, string) error
	// liveModels / setModels read and swap the live model list; a nil
	// setModels means the list cannot be swapped live.
	liveModels func() map[string][]string
	setModels  func(map[string][]string)
	// load reads the config file (config.Load in production).
	load func(path string) (config.Config, error)

	mu sync.Mutex
}

// appLaneModelSwapper is the live model-list swap a daemon proxy may offer
// (internal/proxy.Proxy does; a build without the proxy does not).
type appLaneModelSwapper interface {
	AppLaneModels() map[string][]string
	SetAppLaneModels(map[string][]string)
}

// newAppLaneReloader binds the reloader to a running daemon's proxy and its
// gateway.providers install seam. A nil gw (no install seam on this process)
// leaves no live table to install into, so every change takes the restart
// path, as before.
func newAppLaneReloader(configPath string, p daemonProxy, gw *gatewayProvidersHandle, logger *slog.Logger) *appLaneReloader {
	if logger == nil {
		logger = slog.Default()
	}
	r := &appLaneReloader{configPath: configPath, logger: logger, load: loadAppLaneConfig}
	if p == nil || gw == nil {
		return r
	}
	r.orgTableInForce = func() bool {
		f := gw.Facts()
		return f.HasOrgRail && f.InertReason == ""
	}
	r.liveLanes = p.LaneTable
	r.applyLanes = gw.Apply
	if m, ok := p.(appLaneModelSwapper); ok {
		r.liveModels, r.setModels = m.AppLaneModels, m.SetAppLaneModels
	}
	return r
}

// gatewayProvidersClearWithLanes is the gateway.providers install seam's
// clear for a daemon whose app lanes reload live (W1-UPKEEP request 2, merge
// item M24): restore puts back the boot ([proxy] + [proxy.org_route]) lane
// table and org-route, then the lane reloader re-reads the config, so a lane
// hot-added since boot survives the withdrawal of an organization's table
// instead of vanishing until the next config save or restart. gw is read
// when the clear runs (the handle is built with this closure); Clear resets
// the handle's org-table facts before it calls the closure, so the reload is
// not held back by the table being withdrawn. The reloader is idempotent.
func gatewayProvidersClearWithLanes(restore func(), configPath string, p daemonProxy, gw **gatewayProvidersHandle, logger *slog.Logger) func() {
	if logger == nil {
		logger = slog.Default()
	}
	return func() {
		restore()
		if _, err := newAppLaneReloader(configPath, p, *gw, logger).Reload(); err != nil {
			logger.Warn("app lane: reload after the organization's lane table was cleared failed; the boot lane table serves until the next config save or start", "err", err)
		}
	}
}

// loadAppLaneConfig reads the global config file the daemon started from.
func loadAppLaneConfig(path string) (config.Config, error) {
	resolved, err := config.ResolveGlobalPath(path)
	if err != nil {
		return config.Config{}, err
	}
	return config.Load(config.LoadOptions{GlobalPath: resolved})
}

// Reload installs config's lane table and model list live where
// applane.PlanReload allows, and returns the plan it followed. An install
// error leaves the previous table serving (SetLaneTable is all-or-nothing);
// it is returned and logged, never fatal.
func (r *appLaneReloader) Reload() (applane.ReloadPlan, error) {
	if r == nil {
		return applane.ReloadPlan{Action: applane.ReloadRestart, Reason: applane.ReasonNoLiveTable}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, err := r.load(r.configPath)
	if err != nil {
		return applane.ReloadPlan{}, fmt.Errorf("app lane reload: %w", err)
	}
	in := applane.ReloadInput{
		ConfigUpstreams:   cfg.Proxy.Upstreams,
		ConfigAutoDefault: cfg.Proxy.AutoDefaultLane,
		ConfigModels:      cfg.Proxy.AppLanes.Models,
		ModelsSwappable:   r.setModels != nil,
	}
	if r.orgTableInForce != nil {
		in.OrgTableInForce = r.orgTableInForce()
	}
	if r.liveLanes != nil && r.applyLanes != nil {
		in.LiveKnown = true
		in.LiveUpstreams, in.LiveAutoDefault = r.liveLanes()
	}
	if r.liveModels != nil {
		in.LiveModels = r.liveModels()
	}
	plan := applane.PlanReload(in)
	for _, st := range plan.Steps {
		switch {
		case st.Lanes:
			if err := r.applyLanes(st.Upstreams, st.AutoDefault); err != nil {
				r.logger.Warn("app lane: hot reload refused; the previous lane table keeps serving until the next start", "err", err)
				return plan, fmt.Errorf("app lane reload: %w", err)
			}
		case st.Models:
			r.setModels(st.ModelList)
		}
	}
	switch plan.Action {
	case applane.ReloadApply:
		r.logger.Info("app lane: lane table reloaded without a restart", "reason", plan.Reason,
			"added", plan.Added, "removed", plan.Removed, "repointed", plan.Repointed)
	case applane.ReloadRestart:
		r.logger.Info("app lane: lane change applies at the next start", "reason", plan.Reason)
	}
	return plan, nil
}

// Hook is the reloader as a config-saved hook (Options.OnConfigSaved).
func (r *appLaneReloader) Hook() {
	_, _ = r.Reload()
}

// chainConfigReload runs every non-nil config-saved hook in order (nil when
// there is none, so "no hook wired" still reads as nil).
func chainConfigReload(hooks ...func()) func() {
	var live []func()
	for _, h := range hooks {
		if h != nil {
			live = append(live, h)
		}
	}
	if len(live) == 0 {
		return nil
	}
	return func() {
		for _, h := range live {
			h()
		}
	}
}

func printAppLanes(w io.Writer, cfg config.Config) {
	lanes := applane.List(cfg.Proxy.Upstreams, cfg.Proxy.AppLanes.Models, cfg.Proxy.Port)
	if len(lanes) == 0 {
		fmt.Fprintln(w, "No app lanes. Add one with: observer apps lane add openai")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tCLIENT BASE URL\tUPSTREAM\tMODELS")
	for _, l := range lanes {
		models := "(any)"
		if len(l.Models) > 0 {
			models = strings.Join(l.Models, ",")
			if l.ModelsFrom == applane.AllLanesKey {
				models += " (from *)"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", l.ID, l.Kind, l.ClientBaseURL, l.Upstream, models)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\nBudget: %s ([proxy.app_lanes] budget)\n", cfg.Proxy.AppLanes.BudgetMode())
	if applane.CapSpendSource(cfg.Observability.Enabled) == applane.CapSpendProcess {
		fmt.Fprintf(w, "Caps are per daemon process: %s.\n", applane.CapSpendProcessNote)
	}
}
