//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// TestHostedKeptAliveCaps (lead review 2026-12-07, items 2 and 3): a
// kept-alive box lives up to the row's max_lifetime_seconds, lowered by a
// max_run_minutes the person or the organization set (a lowering-only pin
// always bounds it) and by the vendor's own cap; the shipped 60-minute and
// 240-box-minute defaults do not apply; a daily cap someone set does.
func TestHostedKeptAliveCaps(t *testing.T) {
	def := config.Default().Terminal.Sandbox.Hosted
	step, life := 15*time.Minute, 24*time.Hour
	with := func(set config.HostedLimitKeys, run, daily int) config.TerminalSandboxHostedConfig {
		c := def
		c.LimitsSet, c.MaxRunMinutes, c.DailyBoxMinutes = set, run, daily
		return c
	}
	for _, tc := range []struct {
		name      string
		cfg       config.TerminalSandboxHostedConfig
		vendorCap int
		want      hostedSpendCaps
	}{
		{"defaults do not apply", def, 0, hostedSpendCaps{FirstMinutes: 15, LifeMinutes: 1440, Step: step, MaxLife: life}},
		{"an org pin of 30 minutes bounds the whole life", with(config.HostedLimitKeys{MaxRunMinutes: true}, 30, 240), 0, hostedSpendCaps{FirstMinutes: 15, LifeMinutes: 30, Step: step, MaxLife: 30 * time.Minute}},
		{"a pin below the step shortens the step", with(config.HostedLimitKeys{MaxRunMinutes: true}, 10, 240), 0, hostedSpendCaps{FirstMinutes: 10, LifeMinutes: 10, Step: 10 * time.Minute, MaxLife: 10 * time.Minute}},
		{"a daily cap someone set applies", with(config.HostedLimitKeys{DailyBoxMinutes: true}, 60, 600), 0, hostedSpendCaps{FirstMinutes: 15, LifeMinutes: 1440, DailyBoxMinutes: 600, Step: step, MaxLife: life}},
		{"the vendor's own cap", def, 120, hostedSpendCaps{FirstMinutes: 15, LifeMinutes: 120, Step: step, MaxLife: 120 * time.Minute}},
		{"the lower of the vendor's cap and a pin", with(config.HostedLimitKeys{MaxRunMinutes: true}, 90, 240), 120, hostedSpendCaps{FirstMinutes: 15, LifeMinutes: 90, Step: step, MaxLife: 90 * time.Minute}},
	} {
		if got := hostedKeptAliveCaps(tc.cfg, tc.vendorCap, step, life); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestHostedSpendCapsAndConsentFacts: a row whose box gets its whole
// timeout keeps max_run_minutes and the daily cap; a kept-alive row's
// consent states its first grant, its whole life and no daily cap.
func TestHostedSpendCapsAndConsentFacts(t *testing.T) {
	full := config.Default()
	v, _ := sandboxremote.VendorFor(sandboxremote.VendorE2B)
	d := &hostedDriver{cfg: full.Terminal.Sandbox.Hosted, vendor: v, r: &sandboxRuntime{cfg: full.Terminal.Sandbox}, now: time.Now}
	if got := d.spendCaps(); got != (hostedSpendCaps{FirstMinutes: 60, LifeMinutes: 60, DailyBoxMinutes: 240}) {
		t.Errorf("a whole-timeout row: %+v", got)
	}
	d.reg = hostedVendorReg{lifetime: func(*hostedDriver) (time.Duration, time.Duration) { return 15 * time.Minute, 24 * time.Hour }}
	var f sandboxremote.ConsentFacts
	hostedApplyCapFacts(&f, d.spendCaps())
	if f.MaxRunMinutes != 1440 || f.DailyBoxMinutes != 0 || f.KeepAliveMinutes != 15 {
		t.Errorf("a kept-alive row's consent facts: %+v", f)
	}
	if line := sandboxremote.SpendCapLine("SandHold", f); line == sandboxremote.SpendCapLine("SandHold", sandboxremote.ConsentFacts{MaxRunMinutes: 60, DailyBoxMinutes: 240}) {
		t.Errorf("the kept-alive consent says the whole-timeout sentence: %q", line)
	}
}
