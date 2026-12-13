package main

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// envTelemetryLane turns on the pseudonymous usage-telemetry lane (private
// fork) on top of the device-key intake under /v1/telemetry/* that v1.49.1
// already serves: linked machines, view tokens, the person's own pages
// /me/telemetry/ and /machines/ on serve, the tier ceiling and feature list
// on the device routes, and the Telemetry screen on staff serve. Off by
// default: with it off every route only the lane adds answers 404 and the
// seven device routes answer exactly as they did before the lane merged.
const envTelemetryLane = "SBCI_TELEMETRY_LANE"

// telemetryLaneConfig reads SBCI_TELEMETRY_LANE: "1" is on, unset, "" or "0"
// is off, and any other value is refused (a typo must not silently open or
// close the intake).
func telemetryLaneConfig(getenv func(string) string) (bool, error) {
	switch v := strings.TrimSpace(getenv(envTelemetryLane)); v {
	case "1":
		return true, nil
	case "", "0":
		return false, nil
	default:
		return false, fmt.Errorf("observer-cloud: %s=%q: want 1 (on) or 0 (off)", envTelemetryLane, v)
	}
}

// telemetryLaneOn is telemetryLaneConfig for an operator verb: a bad value
// reads as off.
func telemetryLaneOn(getenv func(string) string) bool {
	on, err := telemetryLaneConfig(getenv)
	return on && err == nil
}

// envTelemetryMaxTier is the highest tier an anonymous install may hold:
// baseline (default), enrichment, error, deep or off (decision 2026-12-11:
// anonymous installs have only the baseline rung unless the operator raises
// it, as observer_reporter's REPORTERD_TELEMETRY_MAX_TIER).
const envTelemetryMaxTier = "SBCI_TELEMETRY_MAX_TIER"

// telemetryMaxTierConfig reads SBCI_TELEMETRY_MAX_TIER; unset is baseline
// and an unknown tier refuses to start.
func telemetryMaxTierConfig(getenv func(string) string) (string, error) {
	v := strings.TrimSpace(getenv(envTelemetryMaxTier))
	if v == "" {
		return contract.TierBaseline, nil
	}
	if !contract.ValidTier(v) {
		return "", fmt.Errorf("observer-cloud: %s=%q: not a telemetry tier (off, baseline, enrichment, error, deep)", envTelemetryMaxTier, v)
	}
	return contract.EffectiveTier(v), nil
}

// laneSwitches is serve's optional-lane configuration.
type laneSwitches struct {
	relayOn          bool
	relayHost        string
	telemetry        bool
	telemetryMaxTier string
}

// serveLaneSwitches reads serve's optional-lane switches together: the
// sealed relay (relayServeConfig) and the telemetry lane with its ceiling.
func serveLaneSwitches(getenv func(string) string) (laneSwitches, error) {
	var l laneSwitches
	var err error
	if l.relayOn, l.relayHost, err = relayServeConfig(getenv); err != nil {
		return laneSwitches{}, err
	}
	if l.telemetry, err = telemetryLaneConfig(getenv); err != nil {
		return laneSwitches{}, err
	}
	if l.telemetryMaxTier, err = telemetryMaxTierConfig(getenv); err != nil {
		return laneSwitches{}, err
	}
	return l, nil
}
