//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_show.go is `observer telemetry show`'s report of what the
// RUNNING daemon decides (v1.49.1 node e2e F2). The kill switch is an
// environment variable, so the shell that runs `show` and the daemon that
// sends can disagree: `show` used to work the gate out in its own process,
// and printed "nothing is emitted or sent" when only the shell set
// OBSERVER_TELEMETRY while a daemon started without it kept sending. It now
// reads the daemon's own GET /api/telemetry/settings through dashCall, the
// CLI's one dashboard client (the daemon that serves this database, found by
// resolveDaemonHandoff). When that cannot be read it keeps the local answer,
// says it is this shell's, and says it cannot tell what is being sent.

// telemetryShowDaemonTimeout bounds the one settings read.
const telemetryShowDaemonTimeout = 10 * time.Second

// readDaemonTelemetrySettings reads the running daemon's telemetry settings
// (GET /api/telemetry/settings) for the config at configPath ("" = the
// default lookup). An error says why they could not be read.
func readDaemonTelemetrySettings(ctx context.Context, configPath string) (telemetrySettingsView, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, telemetryShowDaemonTimeout)
	defer cancel()
	resp, err := dashCall(ctx, configPath, http.MethodGet, "/api/telemetry/settings", nil)
	if err != nil {
		return telemetrySettingsView{}, err
	}
	if resp.Status != http.StatusOK {
		return telemetrySettingsView{}, fmt.Errorf("the daemon answered HTTP %d", resp.Status)
	}
	var v telemetrySettingsView
	if err := json.Unmarshal(resp.Body, &v); err != nil {
		return telemetrySettingsView{}, fmt.Errorf("read the daemon's answer: %w", err)
	}
	// The route always answers live: true; anything else is not its answer.
	if !v.Live {
		return telemetrySettingsView{}, errors.New("the daemon's answer carries no telemetry state")
	}
	return v, nil
}

// printTelemetryShow writes `telemetry show`. d is the running daemon's
// settings, or dErr why they could not be read; shellKill is whether this
// shell sets OBSERVER_TELEMETRY. With the daemon's answer the tier, the
// collector, the state, the endpoint and the kill switch are the daemon's;
// without it they are worked out in this process and labelled so.
func printTelemetryShow(out io.Writer, cfg config.Config, d telemetrySettingsView, dErr error, shellKill bool) {
	tc := cfg.Telemetry
	fromDaemon := dErr == nil
	tier, enabled := tc.EffectiveTier(), tc.Enabled
	if fromDaemon {
		tier, enabled = d.Tier, d.Enabled
	}
	fmt.Fprintf(out, "consent tier:  %s\n", tier)
	fmt.Fprintf(out, "collector:     %s\n", enabledWord(enabled))
	// The one decision (telemetry_gate.go): on by default when not signed in
	// to SuperBased Cloud, after the notice; by consent when signed in.
	if fromDaemon {
		reason := d.Reason
		if reason == "" {
			reason = d.Rule
		}
		fmt.Fprintf(out, "state:         %s\n", reason)
		fmt.Fprintln(out, "source:        the running daemon")
		// The telemetry server's last answer to the daemon (node e2e F3):
		// a pause or stop shows here and under state, never as "on".
		if line := telemetryShowServerLine(d); line != "" {
			fmt.Fprintf(out, "server:        %s\n", line)
		}
		if line := telemetryShowPauseDroppedLine(d); line != "" {
			fmt.Fprintf(out, "dropped:       %s\n", line)
		}
		if d.Active && d.EffectiveTier != "" && d.EffectiveTier != d.Tier {
			fmt.Fprintf(out, "sending at:    %s (the server's ceiling)\n", d.EffectiveTier)
		}
		ep := config.TelemetryEndpoint{URL: d.Endpoint, Source: d.EndpointSource}
		fmt.Fprintf(out, "endpoint:      %s\n", ep.Describe())
		if d.EndpointWarning != "" {
			fmt.Fprintf(out, "WARN:          %s\n", d.EndpointWarning)
		}
	} else {
		// The advice names the dashboard only when one serves this
		// machine (noLocalDashboardReason: the build, the component
		// selection, a daemon started with --no-dashboard).
		fmt.Fprintf(out, "state:         %s\n", telemetryDecision(cfg).Rule.Text(noLocalDashboardReason(cfg) == ""))
		fmt.Fprintln(out, "source:        this shell (the running daemon's state could not be read)")
		ep := tc.ResolveEndpoint()
		fmt.Fprintf(out, "endpoint:      %s\n", ep.Describe())
		if ep.Warning != "" {
			fmt.Fprintf(out, "WARN:          %s\n", ep.Warning)
		}
	}
	if enabled {
		fmt.Fprintf(out, "batch:         every %ds ±10%%, cap %d bytes compressed\n",
			tc.BatchIntervalSeconds, tc.MaxBatchBytes)
	}
	switch {
	case fromDaemon && d.KillSwitch:
		fmt.Fprintln(out, "kill switch:   ENGAGED in the running daemon (it was started with OBSERVER_TELEMETRY set): nothing is emitted or sent")
	case !fromDaemon && shellKill:
		fmt.Fprintln(out, "kill switch:   set in this shell (OBSERVER_TELEMETRY): a daemon started from this shell sends nothing; a running daemon keeps the environment it was started with")
	}
	if fromDaemon && shellKill != d.KillSwitch {
		note := "the running daemon was started with OBSERVER_TELEMETRY set, but this shell does not set it; a daemon restarted from this shell would not have it"
		if shellKill {
			note = "this shell sets OBSERVER_TELEMETRY, but the running daemon was started without it"
			if d.Active {
				note += "; restart the daemon with it set to stop sending"
			} else {
				note += "; it is not sending for the reason under state"
			}
		}
		fmt.Fprintf(out, "note:          %s\n", note)
	}
	if !fromDaemon {
		fmt.Fprintf(out, "\nThe running daemon's telemetry state could not be read (%v), so this cannot say what is being sent.\n", dErr)
	}
	// The off hint follows the daemon's decision. Without it, the shell's
	// kill switch is reported above and never read as "telemetry is off".
	var hint string
	switch {
	case fromDaemon && !d.Active:
		hint = telemetryOffHintFor(d.Tier, d.Enabled, d.KillSwitch)
	case !fromDaemon:
		hint = telemetryOffHintFor(tc.EffectiveTier(), tc.Enabled, false)
	}
	if hint != "" {
		fmt.Fprintln(out, "\n"+hint)
	}
}

// telemetryShowPauseDroppedLine says how many staged events the telemetry
// server's ceiling dropped before they were sent ("" when none).
func telemetryShowPauseDroppedLine(d telemetrySettingsView) string {
	if d.PauseDropped <= 0 {
		return ""
	}
	at := ""
	if d.PauseDroppedAt != "" {
		at = ", last " + d.PauseDroppedAt
	}
	noun := "events"
	if d.PauseDropped == 1 {
		noun = "event"
	}
	return fmt.Sprintf("%d staged %s not sent: the telemetry server paused or limited usage telemetry before they were sent%s", d.PauseDropped, noun, at)
}

// telemetryShowServerLine is the daemon's record of the telemetry server's
// last answer in words ("" when the daemon has not asked it yet).
func telemetryShowServerLine(d telemetrySettingsView) string {
	sv := d.Server
	switch {
	case sv.Stopped:
		return "refused this install (it asked it to stop)"
	case !sv.Checked:
		return ""
	}
	at := ""
	if sv.CheckedAt != "" {
		at = " (asked " + sv.CheckedAt + ")"
	}
	switch {
	case sv.Paused:
		return "paused: not accepting usage telemetry now, highest tier " + nonEmpty(sv.MaxTier, "off") + at + "; asked again every cycle"
	case sv.Limited:
		return "accepts up to " + sv.MaxTier + at
	}
	return "accepting, highest tier " + sv.MaxTier + at
}
