//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"slices"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/guardtest"
	"github.com/marmutapp/superbased-observer/internal/hookctx"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secposture"
)

// guardTestExtras is what `observer guard test` and the Security page's
// Test a command card add to the configured guard, so a dry run answers
// as the hook does (lane sec-install-gate item 3). Today that is the
// install gate: its rows (with the node's [security] switches) and the
// hook's own package check stamped into the dry-run event, read fresh from
// the signed posture (the hook's per-process cache would be stale in the
// daemon). The commit gate and the other pillar rows need the project's
// posture and a quick scan, which a dry run does not run, so they stay out
// of it. Nothing is written: no posture is accepted, no dirty marker
// raised.
func guardTestExtras(configPath string, sec config.SecurityConfig) guardtest.Extras {
	return guardtest.Extras{
		PackRules: securityRulesWithSwitches(sec, securityPackRules(func(id string) bool { return id == securityDepsComponent }, nil)),
		Enrich:    securityDryRunEnrich(configPath),
	}
}

// securityDryRunEnrich is the dry run's install check: while the signed
// guard posture (read now) says the module and its security.deps child are
// active, the hook's own install checker runs for the event, through the
// same hook context step, and the result is stamped into Event.Security
// with security.deps as the only active pack. A posture that does not say
// so stamps nothing, as in the hook.
func securityDryRunEnrich(configPath string) func(context.Context, *policy.Event) {
	return func(ctx context.Context, pe *policy.Event) {
		resolved, err := config.ResolveGlobalPath(configPath)
		if err != nil {
			return
		}
		ld := hookSecurityPostureLoad(guardposture.PosturePath(resolved), guardposture.KeyPath(resolved))
		if secposture.ModuleSignalFrom(ld.State, ld.Posture) != secposture.ModuleActive || !slices.Contains(ld.Posture.SecurityPacks, securityDepsComponent) {
			return
		}
		hc := hookctx.Host(ctx, hookctx.Request{}, hostHookSource(), hookctx.HostProviders{
			Install: securityInstallChecker(configPath),
			Limits:  hookctx.Limits{Install: hookInstallLimit},
		})
		hc.Security = &hookctx.Security{Packs: []string{securityDepsComponent}}
		hc.CheckInstall(ctx, hookctx.InstallRequest{ProjectRoot: hookProjectRoot(pe), Event: pe})
		sec := *hc.Security
		pe.Security = &sec
	}
}
