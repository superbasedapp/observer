//go:build sbo_omit_cloud_intelligence

package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
)

// telemetry_cloudlane_omit.go stands in for the cloud telemetry lane in a build
// without cloud.intelligence: no cloud package is linked. Telemetry still works
// against a self-hosted reporter (`observer telemetry register`).

var errNoCloudTelemetryLane = errors.New("this build has no cloud telemetry lane (cloud.intelligence omitted); register with a self-hosted reporter: observer telemetry register")

func newCloudSender(config.Config, func() string, *telemetry.Collector, *slog.Logger) (telemetrySender, error) {
	return nil, errNoCloudTelemetryLane
}

func cloudConsentSync(config.Config, string) error { return errNoCloudTelemetryLane }

// telemetryCloudSignedIn: a build without the cloud lane cannot sign in to
// SuperBased Cloud, and its telemetry goes only to a self-hosted reporter.
func telemetryCloudSignedIn(config.Config) (bool, error) { return false, nil }

func resetCloudTelemetryID(context.Context, config.Config, *telemetry.Collector) error {
	return errNoCloudTelemetryLane
}

// The stand-ins take the real verbs' flags (--full, --yes), so the line the
// privacy report and the docs give (`observer telemetry delete --yes`)
// answers errNoCloudTelemetryLane in this build, not an unknown-flag error.

func newTelemetryDataCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "data",
		Short: "Show what the telemetry server holds (cloud lane not in this build)",
		RunE:  func(*cobra.Command, []string) error { return errNoCloudTelemetryLane },
	}
	cmd.Flags().Bool("full", false, "include every stored event (no cloud lane in this build)")
	return cmd
}

func newTelemetryDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete server-side telemetry (cloud lane not in this build)",
		RunE:  func(*cobra.Command, []string) error { return errNoCloudTelemetryLane },
	}
	cmd.Flags().Bool("yes", false, "confirm the deletion (no cloud lane in this build)")
	return cmd
}

func telemetryOwnData(context.Context, bool) (json.RawMessage, error) {
	return nil, errNoCloudTelemetryLane
}

func telemetryOwnDelete(context.Context) (json.RawMessage, bool, error) {
	return nil, false, errNoCloudTelemetryLane
}
