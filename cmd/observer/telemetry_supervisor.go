//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
)

// telemetry_supervisor.go turns usage telemetry on in a running daemon
// without a restart (Rahul, 2026-12-03: a dashboard switch that takes effect
// at once). A daemon that started with telemetry off builds no collector and
// no loop (nothing collected, staged or sent); the supervisor waits instead,
// re-reading the config every telemetrySupervisorPoll or when poked (the
// dashboard switch pokes it), and starts the collector and loop the moment
// telemetry is permitted. While it waits it reads one local file and makes
// no network call. Once the loop runs, the loop itself follows the config in
// both directions every cycle (runTelemetryLoop).

// telemetryCollectorRef is the collector handle `observer start` carries
// from buildTelemetryCollector to superviseTelemetry, so start.go names no
// telemetry package (a build without the telemetry component links
// telemetry_omit.go's stand-in instead).
type telemetryCollectorRef = *telemetry.Collector

// telemetrySupervisorPoll is how often a waiting supervisor re-reads the
// config (a var so tests can shorten it).
var telemetrySupervisorPoll = time.Minute

// telemetryWake pokes a waiting supervisor: the consent just changed in this
// process. Buffered so a poke never blocks and pokes coalesce.
var telemetryWake = make(chan struct{}, 1)

// telemetryRuntimeChanged tells this daemon's supervisor to re-read the
// config now. A no-op without a daemon in this process.
func telemetryRuntimeChanged() {
	select {
	case telemetryWake <- struct{}{}:
	default:
	}
}

// superviseTelemetry runs the telemetry loop for the daemon's lifetime.
// collector is the one built at start (nil when telemetry was off then). It
// never returns an error (P1: the rail must never cancel the daemon). The
// one-time notice is not shown here: telemetry starts only once it was
// recorded (or a consent was), so a waiting supervisor starts the moment the
// dashboard, VS Code or a consent records it.
func superviseTelemetry(ctx context.Context, collector *telemetry.Collector, cfg config.Config, configPath string, out io.Writer, logger *slog.Logger) error {
	if collector == nil {
		var cleanup func()
		collector, cfg, cleanup = waitForTelemetry(ctx, configPath, out, logger)
		if collector == nil {
			return nil
		}
		defer cleanup()
	}
	return runTelemetryLoop(ctx, collector, cfg, configPath, logger)
}

// waitForTelemetry blocks until telemetry is permitted (or ctx ends) and
// builds the collector then. collector is nil when ctx ended first.
func waitForTelemetry(ctx context.Context, configPath string, out io.Writer, logger *slog.Logger) (*telemetry.Collector, config.Config, func()) {
	t := time.NewTicker(telemetrySupervisorPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, config.Config{}, func() {}
		case <-t.C:
		case <-telemetryWake:
		}
		cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil || !telemetryShouldStart(cfg) {
			continue
		}
		c, cleanup, enabled, err := buildTelemetryCollector(ctx, configPath)
		if err != nil {
			logger.Warn("telemetry: collector init failed; will retry", "err", err)
			continue
		}
		if !enabled {
			continue
		}
		logger.Info("telemetry: turned on while running; collecting from now", "tier", cfg.Telemetry.EffectiveTier())
		return c, cfg, cleanup
	}
}
