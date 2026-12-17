package dashapi

import "time"

// RestartSelfReport is how the running daemon restarts itself, for the GET
// restart report and the frame's Restart control (operator ruling L-495,
// 2026-12-15).
type RestartSelfReport struct {
	// Mechanism is "in_place" (re-exec, the proxy socket handed over),
	// "respawn" (a watched second daemon, native Windows) or "" (none).
	Mechanism string
	// Refusal, when set, says in plain words why the dashboard does not
	// start a restart here; Command is what to run on the machine instead.
	Refusal string
	Command string
	// Waivable: a restart request with keep_routes (`observer restart
	// --keep-routes`, the person accepting that the routes stay on while
	// the proxy port changes hands) goes ahead despite the refusal.
	Waivable bool
	// FailedAt and Failure describe the last restart that did not take
	// (zero when none since this daemon started): the daemon kept running.
	FailedAt time.Time
	Failure  string
}
