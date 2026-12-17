// restart.go - `observer restart` (L-495): one command that restarts the
// Observer daemon however it was started. It is the same safe restart as
// `observer service restart` (service_saferestart.go): through systemd or
// launchd when they run the daemon, otherwise the daemon's own restart (in
// place on unix, by starting a second daemon and watching it on native
// Windows), keeping the proxy port answering where the daemon can hand it
// over and taking the proxy routes off and back on where it cannot. The
// dashboard's Restart control asks the same daemon restart (POST
// /api/admin/restart), so the CLI and the button do one thing.
package main

import (
	"github.com/spf13/cobra"
)

// newRestartCmd is `observer restart`.
func newRestartCmd() *cobra.Command {
	var (
		system, whenIdle, endRuns, keepRoutes, dryRun bool
		configPath                                    string
		timeout                                       = safeRestartDefaultTimeout
	)
	cmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart the Observer daemon, however it was started, without cutting routed AI sessions",
		Long: "Restarts the daemon (proxy + watcher + dashboard), the same restart as the dashboard's\n" +
			"Restart button and `observer service restart`.\n" +
			"  - Under systemd or launchd it restarts through them.\n" +
			"  - Otherwise the daemon restarts itself, with the same arguments and log: on Linux\n" +
			"    and macOS in place, on native Windows by starting a second daemon and handing\n" +
			"    over once that one serves (the first one keeps running if the second does not).\n" +
			"Where the daemon can hand its proxy port to the new process, AI sessions routed\n" +
			"through it stay connected and no route is taken off. Where it cannot, the proxy\n" +
			"routes come off first (your AI tools reach their providers directly for those\n" +
			"seconds) and go back on once the new proxy answers.\n" +
			"It refuses, changing nothing, inside a session the daemon started (a dashboard\n" +
			"terminal), while sandboxed runs are live (unless --when-idle or --end-sandboxed-runs),\n" +
			"on a managed machine whose organization maintains the routes (use --keep-routes),\n" +
			"and while another restart, stop or start runs. No daemon running: it says so and\n" +
			"names `observer start`.",
		Example: "  observer restart --dry-run\n  observer restart\n  observer restart --when-idle",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if whenIdle && endRuns {
				return errSafeRestartFlags
			}
			if timeout <= 0 {
				timeout = safeRestartDefaultTimeout
			}
			return runSafeRestart(cmd.Context(), safeRestartOptions{
				verb:  "observer restart",
				scope: resolveScope(system), configPath: configPath, keepRoutes: keepRoutes, dryRun: dryRun,
				timeout: timeout, liveRuns: serviceLiveRunChoice(whenIdle, endRuns), out: cmd.OutOrStdout(),
			}, newSafeRestartEnv)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&dryRun, "dry-run", false, "Print how the daemon would be restarted and which routes would be taken off, and change nothing")
	f.BoolVar(&whenIdle, "when-idle", false, "Wait for the live sandboxed runs to finish, then restart")
	f.BoolVar(&endRuns, "end-sandboxed-runs", false, "End the live sandboxed runs (a tool with its own resume continues afterwards), then restart")
	f.BoolVar(&keepRoutes, "keep-routes", false, "Leave the proxy routes on (a request an AI tool sends during the restart fails); the only way on a machine whose organization maintains the routes")
	f.DurationVar(&timeout, "timeout", safeRestartDefaultTimeout, "How long to wait for the new daemon's proxy before giving up (the routes then stay off)")
	f.StringVar(&configPath, "config", "", "Path to config.toml of the daemon to restart (defaults to the installed unit's, else the default lookup)")
	f.BoolVar(&system, "system", false, "Restart the system unit instead of the --user unit (Linux)")
	return cmd
}
