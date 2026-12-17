//go:build sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_view_omit.go: a build without cloud.intelligence has no cloud
// telemetry lane, so it cannot make view tokens (telemetry_view.go).

func telemetryViewOmitted(cfg config.Config) telemetryViewState {
	return telemetryViewState{
		Tokens:   []telemetryViewToken{},
		Reason:   "This build of Observer has no cloud telemetry lane, so it cannot make view tokens. `observer telemetry data` shows what was sent.",
		Endpoint: cfg.Telemetry.EffectiveEndpoint(),
	}
}

func telemetryViewList(_ context.Context, cfg config.Config) (telemetryViewState, error) {
	return telemetryViewOmitted(cfg), errTelemetryViewUnavailable
}

func telemetryViewCreate(_ context.Context, cfg config.Config, _ string, _ time.Duration) (telemetryViewMinted, error) {
	return telemetryViewMinted{telemetryViewState: telemetryViewOmitted(cfg)}, errTelemetryViewUnavailable
}

func telemetryViewRevoke(_ context.Context, cfg config.Config, _ string) (telemetryViewState, int, error) {
	return telemetryViewOmitted(cfg), 0, errTelemetryViewUnavailable
}
