//go:build !sbo_omit_telemetry

package main

import (
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// privacy_telemetry.go is the usage-telemetry row of `observer privacy`
// (privacy.go). A build without the telemetry component (-tags
// sbo_omit_telemetry) reports the row from telemetry_omit.go instead.

// privacyTelemetryDecision is the telemetry decision the usage-telemetry row
// reports (telemetry_gate.go): the notice, a sign-in's consent and the kill
// switch count, not only the two config keys (v1.49.2 FMR1-3, node e2e F6).
// It reads the small telemetry records beside the store and, only when the
// answer depends on it, whether this machine is signed in; never the
// network. A var so tests can set it.
var privacyTelemetryDecision = telemetryDecision

// usageTelemetryRow is the usage-telemetry egress row. Active is this
// process's decision on the local facts; the running daemon also folds in
// the telemetry server's answer (`observer telemetry show`).
func usageTelemetryRow(cfg config.Config) privacyEgress {
	dec := privacyTelemetryDecision(cfg)
	return privacyEgress{
		// The usage telemetry rail (internal/telemetry,
		// cmd/observer/telemetry_loop.go): content-free baseline tier on
		// by default when not signed in, after a one-time notice.
		Name: "usage telemetry",
		Gate: "[telemetry].enabled = true AND a tier above off AND OBSERVER_TELEMETRY unset or \"on\" AND the one-time notice shown to you; " +
			"on a machine not signed in to SuperBased Cloud it is on by default at the content-free baseline tier, on a signed-in machine only after you consent (`observer telemetry consent`). " +
			"The telemetry server can lower the tier or pause it, never raise it",
		Active: dec.On,
		Detail: fmt.Sprintf("Sends a batch of content-free usage events about every 15 minutes (the published telemetry contract: event names, counts, sizes, timings) to %s at your tier. "+
			"At the baseline tier it never sends prompt or output text, code, file contents, file paths, project names or commands; the Diagnostics (deep) tier, only after you consent to it, may add shortened, scrubbed command lines (this version sends none yet). "+
			"A one-time notice says so before the first batch. Off with "+onlyWithDashboard("the dashboard switch (Settings, Account), ")+"`observer telemetry consent off`, OBSERVER_TELEMETRY=off, or [telemetry] enabled = false; an organization's policy cannot turn it on or change it. "+
			"Each prompt cycle carries a label (your prompt, a system nudge or a tool call) that a local classifier assigns on this machine, and a turn id (made on this machine from a random key; it only ties the parts of one prompt together); the prompt text is never sent for it. "+
			"The install is identified by an id derived from a key this machine makes only for usage telemetry (no account); `observer telemetry data` shows what the server holds and `observer telemetry delete --yes` removes it. "+
			"`observer telemetry link` says whether the server offers linking your machines. A node registered with a self-hosted reporter sends there instead. "+
			"Now, on this machine's settings: %s.",
			// The rule's advice names the dashboard only in a build that
			// has it. This report reads no daemon state, so it does not
			// ask whether a daemon was started with --no-dashboard.
			cfg.Telemetry.ResolveEndpoint().Describe(), dec.Rule.Text(dashboardInBuild)),
	}
}
