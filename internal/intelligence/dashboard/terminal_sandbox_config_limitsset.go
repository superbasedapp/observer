package dashboard

import (
	"slices"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// hostedLimitsSetPayload says which of [terminal.sandbox.hosted]'s two spend
// limits config.toml (or an organization pin) sets. The built-in values (60
// and 240 minutes) bind the time-limited rows whether set or not, but a
// kept-alive row (SandHold) applies a limit only when it is set
// (config.TerminalSandboxHostedConfig.KeptAliveLimits), so the panel needs
// the difference to say so. On a PUT, a key marked set is written even when
// its value equals the one loaded, which is how a user sets exactly 60 or
// 240: the save pipeline otherwise writes only changed values.
type hostedLimitsSetPayload struct {
	MaxRunMinutes   bool `json:"max_run_minutes"`
	DailyBoxMinutes bool `json:"daily_box_minutes"`
}

// hostedLimitSetRows is the one table of the two limits: the payload flag,
// the config's flag, the value and the file key.
var hostedLimitSetRows = []struct {
	path  []string
	sent  func(*hostedLimitsSetPayload) bool
	flag  func(*config.HostedLimitKeys) *bool
	pin   func(*config.HostedLimitKeys) *int
	value func(config.TerminalSandboxHostedConfig) int
}{
	{
		[]string{"terminal", "sandbox", "hosted", "max_run_minutes"},
		func(p *hostedLimitsSetPayload) bool { return p.MaxRunMinutes },
		func(k *config.HostedLimitKeys) *bool { return &k.MaxRunMinutes },
		func(k *config.HostedLimitKeys) *int { return &k.MaxRunMinutesPin },
		func(h config.TerminalSandboxHostedConfig) int { return h.MaxRunMinutes },
	},
	{
		[]string{"terminal", "sandbox", "hosted", "daily_box_minutes"},
		func(p *hostedLimitsSetPayload) bool { return p.DailyBoxMinutes },
		func(k *config.HostedLimitKeys) *bool { return &k.DailyBoxMinutes },
		func(k *config.HostedLimitKeys) *int { return &k.DailyBoxMinutesPin },
		func(h config.TerminalSandboxHostedConfig) int { return h.DailyBoxMinutes },
	},
}

// hostedKeptAlivePayload is what a kept-alive row (SandHold) actually
// applies (config.TerminalSandboxHostedConfig.KeptAliveLimits): an
// organization pin's own number, else a value the file sets, else 0 for no
// limit. The panel shows it, never the built-in 60 or 240 SandHold ignores.
type hostedKeptAlivePayload struct {
	MaxRunMinutes   int `json:"max_run_minutes"`
	DailyBoxMinutes int `json:"daily_box_minutes"`
}

// hostedKeptAliveToPayload reports the effective kept-alive limits.
func hostedKeptAliveToPayload(c config.TerminalSandboxHostedConfig) *hostedKeptAlivePayload {
	run, daily := c.KeptAliveLimits()
	return &hostedKeptAlivePayload{MaxRunMinutes: run, DailyBoxMinutes: daily}
}

// hostedLimitsSetToPayload reports the loaded config's flags.
func hostedLimitsSetToPayload(k config.HostedLimitKeys) *hostedLimitsSetPayload {
	return &hostedLimitsSetPayload{MaxRunMinutes: k.MaxRunMinutes, DailyBoxMinutes: k.DailyBoxMinutes}
}

// hostedLimitsAlsoWrite returns the patches that write each limit the PUT
// marks set, that the loaded file did not set (loaded) and whose value the
// save leaves unchanged (a changed value is already in the save's own
// diff), with the dotted keys for the save's changed list.
func hostedLimitsAlsoWrite(sent *hostedLimitsSetPayload, loaded config.HostedLimitKeys, prev, cfg config.Config) ([]config.Patch, []string) {
	if sent == nil {
		return nil, nil
	}
	var patches []config.Patch
	var keys []string
	for _, row := range hostedLimitSetRows {
		v := row.value(cfg.Terminal.Sandbox.Hosted)
		if !row.sent(sent) || *row.flag(&loaded) || v != row.value(prev.Terminal.Sandbox.Hosted) {
			continue
		}
		dotted := strings.Join(row.path, ".")
		patches = append(patches, config.Patch{Dotted: dotted, Path: slices.Clone(row.path), Value: int64(v)})
		keys = append(keys, dotted)
	}
	return patches, keys
}

// hostedLimitsAfterSave is which limits the file sets after a save: those
// it set already, those the PUT marked set, and those whose value changed
// (the save's own diff writes them). For a key this save newly writes, an
// organization pin's number becomes the pin-lowered value, the one the next
// load gives it (a pin only lowers a value the file sets). A key the file
// already set, or one the pin alone sets (sent back marked, unchanged), keeps
// what the load reported.
func hostedLimitsAfterSave(sent *hostedLimitsSetPayload, loaded config.HostedLimitKeys, before, after config.TerminalSandboxHostedConfig) config.HostedLimitKeys {
	out := loaded
	for _, row := range hostedLimitSetRows {
		changed := row.value(before) != row.value(after)
		if !changed && (sent == nil || !row.sent(sent) || *row.flag(&loaded)) {
			continue
		}
		*row.flag(&out) = true
		if pin := *row.pin(&out); pin > 0 {
			if v := row.value(after); v > 0 && v < pin {
				*row.pin(&out) = v
			}
		}
	}
	return out
}
