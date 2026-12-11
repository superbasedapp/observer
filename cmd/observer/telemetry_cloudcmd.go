//go:build !sbo_omit_cloud_intelligence

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
)

// The user's own-data controls on the cloud telemetry lane (telemetry plan
// Step 5.2): see what the server holds, delete it, or rotate to a new key.
// They act on this machine's install (the id derived from its cloud device
// key) and need no consent: withdrawing consent must never take away the
// ability to see or delete what was sent.

// ownTelemetryLane opens the lane for an own-data action. A node registered
// with a self-hosted reporter is refused: its data lives on that reporter.
//
// TEL-2: these act on a record the server already holds, so they never
// create one and honour the kill switch. With the kill switch on nothing is
// reached, except the delete of a record the server holds (deleting is the
// person's own removal of data already sent). A machine the server holds no
// record for (telemetry_cloud_registered) answers locally, unless telemetry
// is on: then its sender creates the record on its next cycle anyway.
func ownTelemetryLane(cfg config.Config) (*cloudgateway.TelemetryLane, error) {
	return ownTelemetryLaneFor(cfg, false)
}

// ownTelemetryLaneFor is ownTelemetryLane; deleting marks the delete.
func ownTelemetryLaneFor(cfg config.Config, deleting bool) (*cloudgateway.TelemetryLane, error) {
	if telemetryLoadToken(cfg) != "" {
		return nil, fmt.Errorf("this node sends to a self-hosted reporter (%s); use that reporter's /v1/me endpoints", cfg.Telemetry.EffectiveEndpoint())
	}
	registered := telemetryCloudRegistered(cfg)
	switch {
	case deleting && !registered:
		return nil, errTelemetryNothingHeld
	case !deleting && config.TelemetryKillSwitchActive():
		return nil, errTelemetryKillSwitch
	case !registered && !telemetryShouldStart(cfg):
		return nil, errTelemetryNothingHeld
	}
	return openTelemetryLane(cfg, func() string { return cfg.Telemetry.EffectiveTier() })
}

func newTelemetryDataCmd() *cobra.Command {
	var full bool
	cmd := &cobra.Command{
		Use:   "data",
		Short: "Show what the telemetry server holds for this machine (--full: every event)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := telemetryOwnData(cmd.Context(), full)
			if err != nil {
				return err
			}
			return printIndentedJSON(cmd, raw)
		},
	}
	cmd.Flags().BoolVar(&full, "full", false, "include every stored event (an export)")
	return cmd
}

func newTelemetryDeleteCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete everything the telemetry server holds for this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !yes {
				return fmt.Errorf("telemetry delete removes this machine's server-side telemetry; re-run with --yes to confirm")
			}
			raw, stillOn, err := telemetryOwnDelete(cmd.Context())
			if err != nil {
				return err
			}
			if err := printIndentedJSON(cmd, raw); err != nil {
				return err
			}
			if stillOn {
				fmt.Fprintln(cmd.OutOrStdout(), "note: telemetry is still on; the next batch starts a new record. Run `observer telemetry consent off` to stop sending.")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm the deletion")
	return cmd
}

// telemetryOwnData is `observer telemetry data` (and GET
// /api/telemetry/data): what the telemetry server holds for this machine,
// as the server's JSON document. full includes every stored event.
func telemetryOwnData(ctx context.Context, full bool) (json.RawMessage, error) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		return nil, err
	}
	lane, err := ownTelemetryLane(cfg)
	if err != nil {
		return nil, err
	}
	raw, err := lane.OwnData(ctx, full)
	if err != nil {
		return nil, fmt.Errorf("read telemetry data: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	return raw, nil
}

// telemetryOwnDelete is `observer telemetry delete --yes` (and POST
// /api/telemetry/delete): delete everything the telemetry server holds for
// this machine. stillOn reports that telemetry is still sending, so the next
// batch starts a new record.
func telemetryOwnDelete(ctx context.Context) (raw json.RawMessage, stillOn bool, err error) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		return nil, false, err
	}
	lane, err := ownTelemetryLaneFor(cfg, true)
	if err != nil {
		return nil, false, err
	}
	raw, err = lane.OwnDelete(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("delete telemetry data: %w", err)
	}
	clearTelemetryCloudRegistered(cfg)
	return raw, telemetryShouldStart(cfg), nil
}

// resetCloudTelemetryID is reset-id on the cloud lane: revoke the install
// server-side first (its history stays until retention ages it out, and the
// old key can never upload again), then clear the device key so the next run
// creates a new key and therefore a new install id. The device key is shared
// with cloud intelligence, so this also signs the machine out of it.
//
// TEL-2: the server revoke is skipped while the kill switch is on and when
// the server holds no record for this machine (revoking would first create
// one). The old key is cleared either way, so it can never upload again.
func resetCloudTelemetryID(ctx context.Context, cfg config.Config, c *telemetry.Collector) error {
	gw, err := cloudgateway.Open(cloudgateway.Options{
		CredDir: cloudCredDir(cfg),
		BaseURL: trimRight(cfg.Telemetry.EffectiveEndpoint(), "/"),
	})
	if err != nil {
		return err
	}
	if telemetryCloudRegistered(cfg) && !config.TelemetryKillSwitchActive() {
		lane, err := gw.Telemetry(func() string { return cfg.Telemetry.EffectiveTier() })
		if err != nil {
			return err
		}
		if err := lane.OwnRevoke(ctx); err != nil {
			return fmt.Errorf("revoke the current install server-side: %w", err)
		}
	}
	clearTelemetryCloudRegistered(cfg)
	if err := gw.ClearCredentials(); err != nil {
		return fmt.Errorf("clear the device key: %w", err)
	}
	if _, err := c.ResetInstallID(ctx); err != nil {
		return err
	}
	return nil
}

func printIndentedJSON(cmd *cobra.Command, raw json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), string(raw))
		return err
	}
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
