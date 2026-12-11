package dashboard

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// terminal_sandbox_config_apps.go is the Settings save's part for
// [terminal.sandbox.apps], the SDK sandbox facility's backend and per-app
// limits (docs/sdk-sandbox.md), edited in the App sandbox limits group of
// the Sandbox isolation settings. It is an embedded block so the payload's
// other fields stay untouched, and a pointer so a client that predates it
// keeps the saved block (without it a Settings save rebuilt
// [terminal.sandbox] from the payload and dropped the block). The values go
// out as the file holds them, so a save that changes none of them writes
// none of them; 0 reads as each key's default.

// terminalSandboxAppsPayload is embedded in terminalSandboxConfigPayload.
type terminalSandboxAppsPayload struct {
	Apps *appsBlockPayload `json:"apps,omitempty"`
}

// appsBlockPayload is the dashboard shape of [terminal.sandbox.apps].
type appsBlockPayload struct {
	Backend            string `json:"backend"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	MaxLifetimeSeconds int    `json:"max_lifetime_seconds"`
	BoxesAtOnce        int    `json:"boxes_at_once"`
	RunsPerMinute      int    `json:"runs_per_minute"`
	BoxMinutesPerDay   int    `json:"box_minutes_per_day"`
}

// appsPayloadFor is the block's read shape.
func appsPayloadFor(c config.TerminalSandboxConfig) terminalSandboxAppsPayload {
	a := c.Apps
	return terminalSandboxAppsPayload{Apps: &appsBlockPayload{
		Backend: a.Backend, TimeoutSeconds: a.TimeoutSeconds, MaxLifetimeSeconds: a.MaxLifetimeSeconds,
		BoxesAtOnce: a.BoxesAtOnce, RunsPerMinute: a.RunsPerMinute, BoxMinutesPerDay: a.BoxMinutesPerDay,
	}}
}

// applyTo sets the sent block on next (normalizedSandboxConfig, before the
// validation).
func (p terminalSandboxAppsPayload) applyTo(next *config.TerminalSandboxConfig) {
	if p.Apps == nil {
		return
	}
	next.Apps = config.TerminalSandboxAppsConfig{
		Backend: strings.TrimSpace(p.Apps.Backend), TimeoutSeconds: p.Apps.TimeoutSeconds, MaxLifetimeSeconds: p.Apps.MaxLifetimeSeconds,
		BoxesAtOnce: p.Apps.BoxesAtOnce, RunsPerMinute: p.Apps.RunsPerMinute, BoxMinutesPerDay: p.Apps.BoxMinutesPerDay,
	}
}

// keepUnsent puts the saved block back when the body left it out.
func (p terminalSandboxAppsPayload) keepUnsent(next *config.TerminalSandboxConfig, saved config.TerminalSandboxConfig) {
	if p.Apps == nil {
		next.Apps = saved.Apps
	}
}
