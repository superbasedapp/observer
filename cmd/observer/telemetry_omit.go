//go:build sbo_omit_telemetry

package main

import (
	"context"
	"io"
	"log/slog"
	"net/netip"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// telemetry_omit.go stands in for the usage telemetry wiring (the
// telemetry*.go files and privacy_telemetry.go) in a build without the
// telemetry component (-tags sbo_omit_telemetry, ledger PSA-2):
// internal/telemetry, its contract and reporterhttp packages and
// internal/telemetrygate are not linked, nor the store's telemetry seam
// (internal/store/telemetry.go), so this binary collects, stages and sends
// no usage telemetry. `observer start` builds no collector and starts no
// loop, the [telemetry] section still loads but is never obeyed, `observer
// telemetry` answers "not in this build" (exit 3), the dashboard registers
// no /api/telemetry route (a plain 404) and `observer privacy` reports the
// row as not in this build and says this build sends no usage telemetry
// (privacy.go's telemetryInBuild). Rows an earlier build staged in the
// node-local telemetry tables stay in the database and are never sent; a
// record the telemetry server holds for this machine is managed from a
// build that has the component (`observer telemetry data`, `observer
// telemetry delete`).
// Every prebuilt edition includes telemetry (operator ruling L-490); only a
// custom build leaves it out.
func init() { components.MarkOmitted("telemetry") }

// omittedTelemetryCollector is the collector handle of a build without the
// telemetry component: there is never one.
type omittedTelemetryCollector struct{}

// telemetryCollectorRef is the handle start.go carries; always nil here.
type telemetryCollectorRef = *omittedTelemetryCollector

// newTelemetryCmd registers `observer telemetry` as a compiled-out verb.
func newTelemetryCmd() *cobra.Command {
	return compiledOutVerb("telemetry", "Usage telemetry (not in this build)", "telemetry")
}

// offerTelemetryNotice shows nothing: there is no telemetry to give notice of.
func offerTelemetryNotice(string, io.Writer, *slog.Logger, bool) {}

// buildTelemetryCollector builds nothing and reports telemetry off.
func buildTelemetryCollector(context.Context, string) (telemetryCollectorRef, func(), bool, error) {
	return nil, func() {}, false, nil
}

// superviseTelemetry starts no loop and returns at once.
func superviseTelemetry(context.Context, telemetryCollectorRef, config.Config, string, io.Writer, *slog.Logger) error {
	return nil
}

// telemetryDashboardRoutes registers no route: the usage telemetry card's
// routes are absent from this build.
func telemetryDashboardRoutes(func(context.Context, netip.AddrPort, netip.AddrPort) (string, string)) []dashapi.ExtraRoute {
	return nil
}

// usageTelemetryRow is the usage-telemetry row of `observer privacy` in a
// build without the component: never active, whatever [telemetry] says.
func usageTelemetryRow(config.Config) privacyEgress {
	return privacyEgress{
		Name:   "usage telemetry",
		Gate:   "not in this build: the telemetry component is compiled out (-tags sbo_omit_telemetry), so no setting turns it on",
		Active: false,
		Detail: "Not in this build (the telemetry component is compiled out): this binary links neither the telemetry collector nor its sender, so it never sends usage telemetry, whatever [telemetry] or OBSERVER_TELEMETRY say. Every prebuilt edition includes it; only a custom build leaves it out.",
	}
}
