package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// sandbox_sandhold.go is the [terminal.sandbox.sandhold] block of the
// SandHold hosted row (beta, explicit-only). It is read only while the
// terminals.sandbox.sandhold component is selected AND "sandhold" is in
// [terminal.sandbox].backends. The node the row runs on is never a key
// here: it is the one `observer sandbox connect <node-url>` (or the
// dashboard's SandHold card) signed this machine in to, or $SANDHOLD_URL
// with $SANDHOLD_API_KEY for CI. No credential is ever a key here either:
// the key lives in the OS keychain (service sbo-sandbox-sandhold-v1).

// TerminalSandboxSandHoldConfig is [terminal.sandbox.sandhold].
type TerminalSandboxSandHoldConfig struct {
	// Template is a template the node holds: a setup (isolation, network,
	// size, packages), not an image that carries the agent tool ("" is the
	// node's default template). The tool installs from its vendor at first
	// start whichever template is named, on the internet tier only.
	Template string `toml:"template"`
	// BoxBinary is an absolute path to a Linux observer binary of this
	// version for the box ("" uses the running binary when it is a Linux
	// binary of the box's architecture).
	BoxBinary string `toml:"box_binary"`
	// TimeoutSeconds is the lifetime a box is created with: the node stops
	// it by itself after this long unless Observer keeps it alive. Default
	// 900 (15 minutes), 60 to 86400. While the run is active, the driver
	// extends it through the node's timeout API, up to MaxLifetimeSeconds.
	TimeoutSeconds int `toml:"timeout_seconds"`
	// MaxLifetimeSeconds is how long the keep-alive may keep one box alive
	// in all, counted from its create. Default 86400 (a day); a larger value
	// is allowed, and the node's own maximum and [terminal.sandbox.hosted]
	// caps still apply. A refused extension is shown in the terminal, never
	// hidden; the box then stops at its last granted time.
	MaxLifetimeSeconds int `toml:"max_lifetime_seconds"`
	// AllowPause lets the node pause or hibernate a box (a memory image of
	// a live box). Default false: Observer never asks for a pause on an
	// agent run and never pauses a box a client is attached to. SandHold's
	// sandbox API (contract 579aec2bc9) offers no pause at all, so the key
	// is recorded and disclosed but changes no request today.
	AllowPause bool `toml:"allow_pause"`
	// Published is the organization's SandHold node from the managed
	// sandbox body (hosted_sandhold, SandHold phase 3), composed onto the
	// effective config only while that body is in force (a managed
	// enrolment whose grant holds enforce.sandbox); never read from or
	// written to a file. Its zero value (Offered false) means none.
	Published TerminalSandboxSandHoldPublished `toml:"-" json:"-"`
}

// TerminalSandboxSandHoldPublished is the org's SandHold node as the node
// applies it. Every value only narrows what a run gets.
type TerminalSandboxSandHoldPublished struct {
	Offered bool
	// NodeURL is the org's node (the token audience); Issuer is the org's
	// Agent Access issuer a member exchanges its enrolment at ("" when the
	// org server serves none: Agent Access is off).
	NodeURL string
	Issuer  string
	// MinIsolation raises the launch's isolation floor ("" for none).
	MinIsolation string
	// NetworkAllow is the only hosts a box may reach when NetworkAllowSet
	// (an empty list: none).
	NetworkAllow    []string
	NetworkAllowSet bool
	NetworkStrict   bool
	// RequireOrgConnection: runs on the org's node use the org connection
	// only, never a saved or environment key.
	RequireOrgConnection bool
}

// The SandHold lifetime defaults and bounds.
const (
	SandHoldDefaultTimeoutSeconds     = 900
	SandHoldDefaultMaxLifetimeSeconds = 86400
	sandHoldMinTimeoutSeconds         = 60
	sandHoldMaxTimeoutSeconds         = 86400
	// sandHoldMaxLifetimeCeiling is a sanity bound (30 days), far above
	// the default: the node's own maximum is what binds in practice.
	sandHoldMaxLifetimeCeiling = 30 * 86400
)

// EffectiveTimeoutSeconds is TimeoutSeconds with 0 read as the default.
func (c TerminalSandboxSandHoldConfig) EffectiveTimeoutSeconds() int {
	if c.TimeoutSeconds == 0 {
		return SandHoldDefaultTimeoutSeconds
	}
	return c.TimeoutSeconds
}

// EffectiveMaxLifetimeSeconds is MaxLifetimeSeconds with 0 read as the
// default, never below the create timeout.
func (c TerminalSandboxSandHoldConfig) EffectiveMaxLifetimeSeconds() int {
	m := c.MaxLifetimeSeconds
	if m == 0 {
		m = SandHoldDefaultMaxLifetimeSeconds
	}
	return max(m, c.EffectiveTimeoutSeconds())
}

// validateTerminalSandboxSandHold checks [terminal.sandbox.sandhold]. It
// runs from the component section table under terminals.sandbox.sandhold,
// so a bad block of an inactive row is set aside, never a load failure.
func validateTerminalSandboxSandHold(c TerminalSandboxSandHoldConfig) error {
	if c.TimeoutSeconds != 0 && (c.TimeoutSeconds < sandHoldMinTimeoutSeconds || c.TimeoutSeconds > sandHoldMaxTimeoutSeconds) {
		return fmt.Errorf("config: terminal.sandbox.sandhold.timeout_seconds must be %d to %d", sandHoldMinTimeoutSeconds, sandHoldMaxTimeoutSeconds)
	}
	if c.MaxLifetimeSeconds != 0 {
		if c.MaxLifetimeSeconds > sandHoldMaxLifetimeCeiling {
			return fmt.Errorf("config: terminal.sandbox.sandhold.max_lifetime_seconds must be at most %d (30 days)", sandHoldMaxLifetimeCeiling)
		}
		if c.MaxLifetimeSeconds < c.EffectiveTimeoutSeconds() {
			return errors.New("config: terminal.sandbox.sandhold.max_lifetime_seconds must be at least timeout_seconds")
		}
	}
	if t := c.Template; t != "" && (strings.TrimSpace(t) != t || strings.ContainsAny(t, "\r\n\t") || len(t) > 256) {
		return errors.New("config: terminal.sandbox.sandhold.template must be one line of at most 256 characters with no surrounding spaces")
	}
	if c.BoxBinary != "" && !filepath.IsAbs(c.BoxBinary) {
		return errors.New("config: terminal.sandbox.sandhold.box_binary must be an absolute path")
	}
	return nil
}
