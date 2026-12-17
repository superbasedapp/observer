package dashboard

import (
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// restart_self.go: the GET restart report's half about how this daemon
// restarts itself (operator ruling L-495, 2026-12-15). The frame's Restart
// control shows the button only where the restart can run, and otherwise
// the reason and the command to type on the machine.

// standaloneRestartRefusal is the reason a dashboard with no restart hook
// gives (the standalone `observer dashboard`, which serves the database but
// is not the daemon). The command to run rides beside it (unavailable_command,
// or command on the POST's 501), so the sentence does not repeat it.
const standaloneRestartRefusal = "This dashboard runs on its own (observer dashboard), not inside the daemon, so it cannot restart the daemon."

// addRestartSelf adds self_restart, a refusal with its command, and the
// last restart that did not take to the report.
func addRestartSelf(resp map[string]any, hasHook bool, seam func() dashapi.RestartSelfReport) {
	if !hasHook {
		resp["unavailable_reason"] = standaloneRestartRefusal
		resp["unavailable_command"] = "observer restart"
		return
	}
	if seam == nil {
		return
	}
	rep := seam()
	resp["self_restart"] = rep.Mechanism
	if rep.Refusal != "" {
		resp["available"] = false
		resp["unavailable_reason"] = rep.Refusal
		resp["unavailable_command"] = rep.Command
	}
	if rep.Failure != "" && !rep.FailedAt.IsZero() {
		resp["last_restart_failure"] = map[string]any{
			"at":     rep.FailedAt.UTC().Format(time.RFC3339),
			"reason": rep.Failure,
		}
	}
}
