package config

import (
	"errors"
	"fmt"
	"strings"
)

// sandbox_apps.go is the [terminal.sandbox.apps] block of the SDK sandbox
// facility (docs/sdk-sandbox.md): the boxes an AI app built with one of the
// superbased SDKs asks for through the daemon's loopback API with a
// person-minted app token. It is read only while the apps.sandbox
// component is selected (off by default). No node and no credential is a
// key here: a box is built on a hosted sandbox row that holds app boxes
// (the registry's AppBoxes capability), connected the way that row is
// connected for terminals.

// TerminalSandboxAppsConfig is [terminal.sandbox.apps].
type TerminalSandboxAppsConfig struct {
	// Backend names the sandbox row app boxes are built on. "" picks the
	// first row of [terminal.sandbox].backends that holds app boxes and is
	// selected in this build; a named row must hold app boxes, be listed
	// in [terminal.sandbox].backends and be selected.
	Backend string `toml:"backend"`
	// TimeoutSeconds is the lifetime a box is created with and the most
	// one extension adds. Default 900 (15 minutes), 60 to 86400. An app
	// asks for less, never more.
	TimeoutSeconds int `toml:"timeout_seconds"`
	// MaxLifetimeSeconds is how long extensions may keep one box alive in
	// all, counted from its create. Default 86400 (a day); larger is
	// allowed up to 30 days, and the node's own maximum and
	// [terminal.sandbox.hosted] caps still apply.
	MaxLifetimeSeconds int `toml:"max_lifetime_seconds"`
	// BoxesAtOnce is how many boxes one app may hold at once. Default 2.
	BoxesAtOnce int `toml:"boxes_at_once"`
	// RunsPerMinute is how many commands one app may run per minute.
	// Default 30.
	RunsPerMinute int `toml:"runs_per_minute"`
	// BoxMinutesPerDay is how many box minutes one app may use per UTC
	// day, creates and extensions counted at what they grant. Default 240.
	BoxMinutesPerDay int `toml:"box_minutes_per_day"`
}

// The SDK sandbox defaults and bounds.
const (
	AppsSandboxDefaultTimeoutSeconds     = 900
	AppsSandboxDefaultMaxLifetimeSeconds = 86400
	AppsSandboxDefaultBoxesAtOnce        = 2
	AppsSandboxDefaultRunsPerMinute      = 30
	AppsSandboxDefaultBoxMinutesPerDay   = 240
	appsSandboxMinTimeoutSeconds         = 60
	appsSandboxMaxTimeoutSeconds         = 86400
	appsSandboxMaxLifetimeCeiling        = 30 * 86400
	appsSandboxMaxBoxesAtOnce            = 64
	appsSandboxMaxRunsPerMinute          = 600
	appsSandboxMaxBoxMinutesPerDay       = 64 * 1440
)

// EffectiveTimeoutSeconds is TimeoutSeconds with 0 read as the default.
func (c TerminalSandboxAppsConfig) EffectiveTimeoutSeconds() int {
	if c.TimeoutSeconds == 0 {
		return AppsSandboxDefaultTimeoutSeconds
	}
	return c.TimeoutSeconds
}

// EffectiveMaxLifetimeSeconds is MaxLifetimeSeconds with 0 read as the
// default, never below the create timeout.
func (c TerminalSandboxAppsConfig) EffectiveMaxLifetimeSeconds() int {
	m := c.MaxLifetimeSeconds
	if m == 0 {
		m = AppsSandboxDefaultMaxLifetimeSeconds
	}
	return max(m, c.EffectiveTimeoutSeconds())
}

// appsSandboxBound is one row of the per-app limit table: the key, its
// value, and its upper bound (0 means the default).
type appsSandboxBound struct {
	key      string
	value    int
	ceiling  int
	fallback int
}

func (c TerminalSandboxAppsConfig) bounds() []appsSandboxBound {
	return []appsSandboxBound{
		{"boxes_at_once", c.BoxesAtOnce, appsSandboxMaxBoxesAtOnce, AppsSandboxDefaultBoxesAtOnce},
		{"runs_per_minute", c.RunsPerMinute, appsSandboxMaxRunsPerMinute, AppsSandboxDefaultRunsPerMinute},
		{"box_minutes_per_day", c.BoxMinutesPerDay, appsSandboxMaxBoxMinutesPerDay, AppsSandboxDefaultBoxMinutesPerDay},
	}
}

// EffectiveLimits returns boxes at once, runs per minute and box minutes
// per day with 0 read as each default.
func (c TerminalSandboxAppsConfig) EffectiveLimits() (boxes, runs, minutes int) {
	b := c.bounds()
	v := func(i int) int {
		if b[i].value == 0 {
			return b[i].fallback
		}
		return b[i].value
	}
	return v(0), v(1), v(2)
}

// validateTerminalSandboxApps checks [terminal.sandbox.apps]. It runs from
// the component section table under apps.sandbox, so a bad block while the
// facility is off is set aside, never a load failure.
func validateTerminalSandboxApps(c TerminalSandboxAppsConfig) error {
	if b := c.Backend; b != "" && (strings.TrimSpace(b) != b || len(b) > 64 || strings.ContainsAny(b, " \t\r\n")) {
		return errors.New("config: terminal.sandbox.apps.backend must be a sandbox backend id")
	}
	if c.TimeoutSeconds != 0 && (c.TimeoutSeconds < appsSandboxMinTimeoutSeconds || c.TimeoutSeconds > appsSandboxMaxTimeoutSeconds) {
		return fmt.Errorf("config: terminal.sandbox.apps.timeout_seconds must be %d to %d", appsSandboxMinTimeoutSeconds, appsSandboxMaxTimeoutSeconds)
	}
	if c.MaxLifetimeSeconds != 0 {
		if c.MaxLifetimeSeconds > appsSandboxMaxLifetimeCeiling {
			return fmt.Errorf("config: terminal.sandbox.apps.max_lifetime_seconds must be at most %d (30 days)", appsSandboxMaxLifetimeCeiling)
		}
		if c.MaxLifetimeSeconds < c.EffectiveTimeoutSeconds() {
			return errors.New("config: terminal.sandbox.apps.max_lifetime_seconds must be at least timeout_seconds")
		}
	}
	for _, b := range c.bounds() {
		if b.value < 0 || b.value > b.ceiling {
			return fmt.Errorf("config: terminal.sandbox.apps.%s must be 1 to %d (0 is the default %d)", b.key, b.ceiling, b.fallback)
		}
	}
	return nil
}
