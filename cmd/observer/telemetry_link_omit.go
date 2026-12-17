//go:build sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_link_omit.go: a build without cloud.intelligence has no cloud
// telemetry lane, so it cannot link machines (telemetry_link.go).

func telemetryLinkOmitted(cfg config.Config) (telemetryLinkView, error) {
	return telemetryLinkView{
		Machines: []telemetryLinkMachine{},
		Reason:   "This build of Observer has no cloud telemetry lane, so it cannot link machines.",
		Endpoint: cfg.Telemetry.EffectiveEndpoint(),
	}, errTelemetryLinkUnavailable
}

func telemetryLinkStatus(_ context.Context, cfg config.Config) (telemetryLinkView, error) {
	return telemetryLinkOmitted(cfg)
}

func telemetryLinkNew(_ context.Context, cfg config.Config) (telemetryLinkView, error) {
	return telemetryLinkOmitted(cfg)
}

func telemetryLinkJoin(_ context.Context, cfg config.Config, _ string) (telemetryLinkView, error) {
	return telemetryLinkOmitted(cfg)
}

func telemetryLinkLeave(_ context.Context, cfg config.Config) (telemetryLinkView, error) {
	return telemetryLinkOmitted(cfg)
}

func telemetryLinkRemove(_ context.Context, cfg config.Config, _ string) (telemetryLinkView, error) {
	return telemetryLinkOmitted(cfg)
}
