//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
)

// terminal_sandbox_hosted_adoptgate.go is what a re-adoption of a hosted
// run checks and claims before it reaches the box (the reattach review of
// 2026-12-07): the run is claimed for the adopting process under the state
// lock, so a second adopt or a plain delete is refused while it runs (item
// 1), and the settings in force now are judged again, as a launch would be:
// the component, the organization's allowed backends, the person's consent
// and any limit lowered since the run started (item 6).

// hostedAdoptCmdline is what a re-adoption's /proc cmdline holds (its argv
// joined by NULs), so hostedHelperAlive counts a claiming adopter as the
// run's live helper.
const hostedAdoptCmdline = "\x00hosted\x00adopt\x00"

// hostedClaimAdopt claims run runID for process pid under the state lock:
// the record's helper pid becomes pid, refused when a live helper or another
// adopter already holds the run. It returns the record as claimed and the
// release, which gives the run up again unless it was removed or taken over
// since.
func hostedClaimAdopt(observerDir, runID string, pid int) (sandboxremote.Record, func(), error) {
	mine := strconv.Itoa(pid)
	var rec sandboxremote.Record
	err := hostedWithState(observerDir, false, func() error {
		p := hostedRecordPath(observerDir, runID)
		r, ok := hostedReadRecordLocked(p)
		if !ok {
			return fmt.Errorf("no hosted box record for run %s", runID)
		}
		if hostedHelperAlive(r.Extra[hostedHelperPIDKey]) {
			return errHostedRunLive(runID)
		}
		if r.Extra == nil {
			r.Extra = map[string]string{}
		}
		r.Extra[hostedHelperPIDKey] = mine
		rec = r
		return hostedWriteOwned(p, r)
	})
	if err != nil {
		return rec, func() {}, err
	}
	release := func() {
		_ = hostedWithState(observerDir, false, func() error {
			p := hostedRecordPath(observerDir, runID)
			r, ok := hostedReadRecordLocked(p)
			if !ok || r.Extra[hostedHelperPIDKey] != mine {
				return nil
			}
			delete(r.Extra, hostedHelperPIDKey)
			return hostedWriteOwned(p, r)
		})
	}
	return rec, release, nil
}

// hostedAdoptLimits are the limits in force at a re-adoption. They only
// lower the kept plan's: a run adopted after a limit was lowered is kept
// alive, and charged, within the lower one.
type hostedAdoptLimits struct {
	set                                                   bool
	keepAliveSeconds, maxLifetimeSeconds, dailyBoxMinutes int
}

// apply lowers p's limits to l's.
func (l hostedAdoptLimits) apply(p *hostedPlanFile) {
	if !l.set {
		return
	}
	lower := func(cur *int, now int) {
		if now > 0 && (*cur <= 0 || now < *cur) {
			*cur = now
		}
	}
	if p.KeepAliveSeconds > 0 {
		lower(&p.KeepAliveSeconds, l.keepAliveSeconds)
		lower(&p.MaxLifetimeSeconds, l.maxLifetimeSeconds)
	}
	lower(&p.DailyBoxMinutes, l.dailyBoxMinutes)
}

// hostedAdoptGate judges a re-adoption against the settings in force now; a
// variable so a test stands in for the config and the organization's
// floors.
var hostedAdoptGate = func(ctx context.Context, observerDir string, rec sandboxremote.Record, v sandboxremote.Vendor) (hostedAdoptLimits, error) {
	cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: daemonConfigPath()})
	if err != nil {
		return hostedAdoptLimits{}, fmt.Errorf("load config: %w", err)
	}
	cfg.Terminal.Sandbox, _ = cliEffectiveSandbox(ctx, cfg, gov.PinsInForce)
	// `observer sandbox hosted adopt` is a CLI process, which holds no
	// floors in memory: the ones the daemon would judge against are
	// installed here, as a CLI launch does, so every reader of the floors
	// in this process sees them (the re-keyed relay record's refusal-audit
	// floor among them; round 3, MUST 1). In the daemon it is a no-op. A
	// floor that may be in force but cannot be read refuses.
	if err := installCLIIsolationFloors(ctx, cfg); err != nil {
		return hostedAdoptLimits{}, fmt.Errorf("%w: %w", errHostedAdoptRefused, err)
	}
	return hostedAdoptCheck(ctx, observerDir, cfg, rec, v, sandboxOrgFloorsFor)
}

// errHostedAdoptRefused prefixes a re-adoption the settings now refuse.
var errHostedAdoptRefused = errors.New("hosted_adopt_refused")

// hostedAdoptCheck is the gate's judgement over a loaded config: the
// Sandboxes and VMs component and sandboxed terminals on, the row's own
// component selected, the row among the organization's allowed backends (a
// floor that cannot be read refuses, as a launch does), and the person's
// consent to the row still recorded, intact, for the run's endpoint and
// region. It returns the row's limits in force now.
func hostedAdoptCheck(ctx context.Context, observerDir string, cfg config.Config, rec sandboxremote.Record, v sandboxremote.Vendor, floorsFor func(context.Context, config.Config) (sandboxselect.Floors, error)) (hostedAdoptLimits, error) {
	refuse := func(format string, a ...any) (hostedAdoptLimits, error) {
		return hostedAdoptLimits{}, fmt.Errorf("%w: %s", errHostedAdoptRefused, fmt.Sprintf(format, a...))
	}
	snap := componentSnapshotForConfig(cfg)
	if !sandboxModuleActive(snap) {
		return refuse("the Sandboxes and VMs component is not active")
	}
	if !cfg.Terminal.Sandbox.Enabled {
		return refuse("sandboxed terminals are off ([terminal.sandbox].enabled is false)")
	}
	reg, ok := hostedVendorRegs[v.ID]
	if !ok {
		return refuse("the %s driver is not in this build", v.Name)
	}
	if reg.component != "" && !sandboxDriverSelected(snap, reg.component) {
		return refuse("%s is not selected in Settings > Components (%s)", v.Name, reg.component)
	}
	floors, err := floorsFor(ctx, cfg)
	if err != nil {
		return refuse("%v", err)
	}
	if floors.AllowedBackends != nil && !slices.Contains(floors.AllowedBackends, v.ID) { // nil: any; empty: none
		return refuse("your organization no longer allows %s sandboxes (allowed: %v)", v.Name, floors.AllowedBackends)
	}
	c := hostedLoadConsent(observerDir, v.ID)
	if verdict := sandboxremote.CheckConsent(c, consentFactsOf(c)); verdict != sandboxremote.ConsentOK {
		return refuse("your agreement to %s runs is not recorded (%s); agree again before re-attaching", v.Name, verdict)
	}
	if c.Facts.Endpoint != rec.Endpoint || c.Facts.Region != rec.Region {
		return refuse("your agreement to %s runs is now for another endpoint or region than this run's", v.Name)
	}
	d := &hostedDriver{cfg: cfg.Terminal.Sandbox.Hosted, vendor: v, r: &sandboxRuntime{cfg: cfg.Terminal.Sandbox, observerDir: observerDir}, reg: reg, now: time.Now}
	caps := d.spendCaps()
	return hostedAdoptLimits{
		set:                true,
		keepAliveSeconds:   int(caps.Step / time.Second),
		maxLifetimeSeconds: int(caps.MaxLife / time.Second),
		dailyBoxMinutes:    caps.DailyBoxMinutes,
	}, nil
}

// consentFactsOf is a record's own facts (none for no record), so
// CheckConsent judges only that it is there, current and intact.
func consentFactsOf(c *sandboxremote.ConsentRecord) sandboxremote.ConsentFacts {
	if c == nil {
		return sandboxremote.ConsentFacts{}
	}
	return c.Facts
}
