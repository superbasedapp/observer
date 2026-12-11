package config

import (
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// HostedLimitKeys records which spend limits of [terminal.sandbox.hosted]
// this node actually set, as opposed to the shipped defaults (60 minutes a
// box, 240 box-minutes a day). A kept-alive hosted row applies only the
// limits set here (lead ruling 2026-12-07): its box is extended while its
// run is active, so the defaults, sized for a box created with its whole
// timeout, would end a long run early. A key counts as set when a merged
// TOML file defines it, when its OBSERVER_* environment override is
// non-empty, or when a verified governance pin replaced it
// (GovernanceOutcome.Applied): an organization's pin always holds.
type HostedLimitKeys struct {
	MaxRunMinutes   bool
	DailyBoxMinutes bool
	// MaxRunMinutesPin and DailyBoxMinutesPin are an organization pin's own
	// value for a key this node did not set (0 otherwise). The pin merge is
	// lowering-only over the node's value, and a node that set nothing
	// carries the shipped default there, so a pin above the default (a
	// daily_box_minutes of 1000) would leave the default in force. A
	// kept-alive row has no default of its own to keep, so it applies the
	// pin's number (KeptAliveLimits).
	MaxRunMinutesPin   int
	DailyBoxMinutesPin int
}

// hostedLimitKeyRows maps each limit key to its flag, the one table the
// file, env and pin readers walk.
var hostedLimitKeyRows = []struct {
	key   string
	flag  func(*HostedLimitKeys) *bool
	pin   func(*HostedLimitKeys) *int
	value func(*TerminalSandboxHostedConfig) *int
}{
	{
		"max_run_minutes",
		func(k *HostedLimitKeys) *bool { return &k.MaxRunMinutes },
		func(k *HostedLimitKeys) *int { return &k.MaxRunMinutesPin },
		func(c *TerminalSandboxHostedConfig) *int { return &c.MaxRunMinutes },
	},
	{
		"daily_box_minutes",
		func(k *HostedLimitKeys) *bool { return &k.DailyBoxMinutes },
		func(k *HostedLimitKeys) *int { return &k.DailyBoxMinutesPin },
		func(c *TerminalSandboxHostedConfig) *int { return &c.DailyBoxMinutes },
	},
}

// hostedLimitKeysOf reads which limit keys the merged files (metas) or the
// environment set.
func hostedLimitKeysOf(metas []toml.MetaData, env func(string) string) HostedLimitKeys {
	var k HostedLimitKeys
	for _, row := range hostedLimitKeyRows {
		for _, m := range metas {
			if m.IsDefined("terminal", "sandbox", "hosted", row.key) {
				*row.flag(&k) = true
			}
		}
		if env != nil && strings.TrimSpace(env("OBSERVER_TERMINAL_SANDBOX_HOSTED_"+strings.ToUpper(row.key))) != "" {
			*row.flag(&k) = true
		}
	}
	return k
}

// withPinned marks every limit key a verified governance pin set (applied
// is GovernanceOutcome.Applied, dotted keys).
func (k HostedLimitKeys) withPinned(applied []string) HostedLimitKeys {
	for _, row := range hostedLimitKeyRows {
		for _, a := range applied {
			if a == "terminal.sandbox.hosted."+row.key {
				*row.flag(&k) = true
			}
		}
	}
	return k
}

// withPinValues records, for every limit key this node did not set (local)
// and a verified pin applied, the value that pin gives a node with no value
// of its own: the pin runs through the real merge (applyGovernancePins)
// over a zero config, so the pin's own number comes out (LowerInt(0, org)).
func (k HostedLimitKeys) withPinValues(local HostedLimitKeys, pinned map[string]any, applied []string) HostedLimitKeys {
	for _, row := range hostedLimitKeyRows {
		key := "terminal.sandbox.hosted." + row.key
		if *row.flag(&local) || !slices.Contains(applied, key) {
			continue
		}
		var probe Config
		applyGovernancePins(&probe, map[string]any{key: pinned[key]}, &GovernanceOutcome{})
		*row.pin(&k) = *row.value(&probe.Terminal.Sandbox.Hosted)
	}
	return k
}

// KeptAliveLimits are the run and daily limits a kept-alive hosted row
// applies (0 = none): a value this node set (already lowered by any pin),
// else an organization pin's own value, else none. The shipped defaults
// never apply to such a row.
func (c TerminalSandboxHostedConfig) KeptAliveLimits() (maxRunMinutes, dailyBoxMinutes int) {
	out := [2]int{}
	for i, row := range hostedLimitKeyRows {
		k := c.LimitsSet
		switch {
		case *row.pin(&k) > 0:
			out[i] = *row.pin(&k)
		case *row.flag(&k):
			out[i] = *row.value(&c)
		}
	}
	return out[0], out[1]
}
