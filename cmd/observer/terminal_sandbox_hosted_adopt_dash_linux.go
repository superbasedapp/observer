//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_ui_dashboard

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
)

// terminal_sandbox_hosted_adopt_dash_linux.go registers the hosted
// re-adoption's run check with the dashboard's "Re-attach in a terminal"
// route on an adoptable leftover box. It is its own file so a build without
// the dashboard (sbo_omit_ui_dashboard) does not link the dashboard package
// through the hosted verbs.
func init() { dashboard.SetSandboxHostedAdoptCheck(hostedAdoptDashCheck) }

// hostedAdoptDashCheck is the route's check: the same ones `observer sandbox
// hosted adopt` makes before any provider call (the run, then the settings
// in force now).
func hostedAdoptDashCheck(ctx context.Context, run string) error {
	obs, err := hostedObserverDir()
	if err != nil {
		return err
	}
	rec, v, _, err := hostedAdoptable(obs, run)
	if err != nil {
		return err
	}
	_, err = hostedAdoptGate(ctx, obs, rec, v)
	return err
}
