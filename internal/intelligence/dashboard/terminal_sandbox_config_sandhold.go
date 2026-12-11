package dashboard

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// terminal_sandbox_config_sandhold.go is the Settings save's part for
// [terminal.sandbox.sandhold], the SandHold hosted row's block (beta),
// edited on the SandHold card in the Sandbox isolation settings. It is an
// embedded block so the payload's other fields stay untouched, and a
// pointer so a client that predates it keeps the saved block. The node
// address and the key are never part of it: the node is the one this
// machine is connected to (POST /api/sandbox/sandhold/connect, or
// `observer sandbox connect`), and the key lives in the OS keychain.

// terminalSandboxSandHoldPayload is embedded in terminalSandboxConfigPayload.
type terminalSandboxSandHoldPayload struct {
	SandHold *sandholdBlockPayload `json:"sandhold,omitempty"`
}

// sandholdBlockPayload is the dashboard shape of [terminal.sandbox.sandhold].
type sandholdBlockPayload struct {
	Template           string `json:"template"`
	BoxBinary          string `json:"box_binary"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	MaxLifetimeSeconds int    `json:"max_lifetime_seconds"`
	AllowPause         bool   `json:"allow_pause"`
}

// sandholdPayloadFor is the block's read shape (0 reads as the default,
// its meaning).
func sandholdPayloadFor(c config.TerminalSandboxConfig) terminalSandboxSandHoldPayload {
	s := c.SandHold
	return terminalSandboxSandHoldPayload{SandHold: &sandholdBlockPayload{
		Template: s.Template, BoxBinary: s.BoxBinary,
		TimeoutSeconds: s.EffectiveTimeoutSeconds(), MaxLifetimeSeconds: s.EffectiveMaxLifetimeSeconds(),
		AllowPause: s.AllowPause,
	}}
}

// applyTo sets the sent block on next (normalizedSandboxConfig, before the
// validation).
func (p terminalSandboxSandHoldPayload) applyTo(next *config.TerminalSandboxConfig) {
	if p.SandHold == nil {
		return
	}
	next.SandHold = config.TerminalSandboxSandHoldConfig{
		Template: strings.TrimSpace(p.SandHold.Template), BoxBinary: strings.TrimSpace(p.SandHold.BoxBinary),
		TimeoutSeconds: p.SandHold.TimeoutSeconds, MaxLifetimeSeconds: p.SandHold.MaxLifetimeSeconds,
		AllowPause: p.SandHold.AllowPause,
	}
}

// keepUnsent puts the saved block back when the body left it out.
func (p terminalSandboxSandHoldPayload) keepUnsent(next *config.TerminalSandboxConfig, saved config.TerminalSandboxConfig) {
	if p.SandHold == nil {
		next.SandHold = saved.SandHold
	}
}
