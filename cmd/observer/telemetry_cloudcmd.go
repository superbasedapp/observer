//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"errors"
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

// errTelemetryServerHoldsNothing is the server's own answer that it holds
// nothing for this machine, once it was asked. It reads as
// errTelemetryNothingHeld (the same 409 nothing_held on the dashboard), with
// words that say the server was asked (v1.49.2 review R2-N2).
var errTelemetryServerHoldsNothing error = telemetryServerHoldsNothing{}

type telemetryServerHoldsNothing struct{}

func (telemetryServerHoldsNothing) Error() string {
	return "the telemetry server holds nothing for this machine"
}

func (telemetryServerHoldsNothing) Is(target error) bool { return target == errTelemetryNothingHeld }

// ownTelemetryLane opens the lane for an own-data action. A node registered
// with a self-hosted reporter is refused: its data lives on that reporter.
//
// TEL-2: these act on a record the server already holds, so they never
// create one and honour the kill switch. With the kill switch on nothing is
// reached, except the delete of a record the server holds (deleting is the
// person's own removal of data already sent). A machine with no registration
// of its own (no telemetry_cloud_registered, no earlier record pending)
// answers locally and reaches no server, telemetry on or off: a telemetry
// server older than 1.49.2 ignores no_create and would create the record the
// person only meant to read or delete (v1.49.2 review M4).
func ownTelemetryLane(cfg config.Config) (*cloudgateway.TelemetryLane, error) {
	return ownTelemetryLaneFor(cfg, false)
}

// telemetrySupportLane is ownTelemetryLane for a support check, which reads
// only the server's config and creates nothing: a machine the server holds no
// record for gets the lane too, and each own action then answers locally,
// without a request (M4).
func telemetrySupportLane(cfg config.Config) (*cloudgateway.TelemetryLane, error) {
	lane, err := ownTelemetryLane(cfg)
	if errors.Is(err, errTelemetryNothingHeld) {
		return openTelemetryLane(cfg, func() string { return cfg.Telemetry.EffectiveTier() })
	}
	return lane, err
}

// ownTelemetryLaneFor is ownTelemetryLane; deleting marks the delete.
func ownTelemetryLaneFor(cfg config.Config, deleting bool) (*cloudgateway.TelemetryLane, error) {
	return ownTelemetryLaneAt(cfg, deleting, false)
}

// ownTelemetryLaneAt is ownTelemetryLaneFor; force opens the lane although
// this machine holds no record of sending (the person's --force: the local
// record was lost, review R2-N2). The kill switch still refuses a read.
func ownTelemetryLaneAt(cfg config.Config, deleting, force bool) (*cloudgateway.TelemetryLane, error) {
	if telemetryLoadToken(cfg) != "" {
		return nil, fmt.Errorf("this node sends to a self-hosted reporter (%s); use that reporter's /v1/me endpoints", cfg.Telemetry.EffectiveEndpoint())
	}
	// held: this machine has a record that the server holds one for it under
	// either key (or the person forces the ask).
	held := force || telemetryCloudRegistered(cfg) || telemetryLegacyRecordPending(cfg)
	switch {
	case deleting && !held:
		return nil, errTelemetryNothingHeld
	case !deleting && config.TelemetryKillSwitchActive():
		return nil, errTelemetryKillSwitch
	case !held:
		return nil, errTelemetryNothingHeld
	}
	return openTelemetryLane(cfg, func() string { return cfg.Telemetry.EffectiveTier() })
}

// telemetryForceHelp is the help of data's --force. delete takes no --force
// (the guard's row for it declares --yes only): a forced read notes each key
// the server holds data under, and delete --yes then deletes it.
const telemetryForceHelp = "ask the telemetry server even though this machine has no record of sending (a changed db_path, a removed record): " +
	"it asks under this machine's usage telemetry key and under the device key version 1.49.1 used, and notes each that holds data, " +
	"so observer telemetry delete --yes then deletes it; a telemetry server running 1.49.2 or later creates nothing for the request"

func newTelemetryDataCmd() *cobra.Command {
	var full, force bool
	cmd := &cobra.Command{
		Use:   "data",
		Short: "Show what the telemetry server holds for this machine (--full: every event)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := telemetryOwnDataAt(cmd.Context(), full, force)
			if err != nil {
				return err
			}
			return printIndentedJSON(cmd, raw)
		},
	}
	cmd.Flags().BoolVar(&full, "full", false, "include every stored event (an export)")
	cmd.Flags().BoolVar(&force, "force", false, telemetryForceHelp)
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
	return telemetryOwnDataAt(ctx, full, false)
}

// telemetryOwnDataAt is telemetryOwnData; force asks the server although
// this machine has no record of sending (`observer telemetry data --force`,
// review R2-N2), under both keys, and notes each key the server holds data
// under, so `observer telemetry delete --yes` then deletes it.
func telemetryOwnDataAt(ctx context.Context, full, force bool) (json.RawMessage, error) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		return nil, err
	}
	lane, err := ownTelemetryLaneAt(cfg, false, force)
	if err != nil {
		return nil, err
	}
	// The record under this machine's telemetry key, or, when there is none,
	// the one an earlier version left under the device key itself (TEL-S3).
	// Neither request creates a record (N1), and the lane opened only because
	// one of the two is recorded (M4) or the person forced the ask.
	if force || telemetryCloudRegistered(cfg) {
		raw, err := lane.OwnData(ctx, full)
		switch {
		case err == nil:
			markTelemetryCloudRegistered(cfg, time.Now())
			if force {
				// A forced read asks under the device key too, so a record
				// 1.49.1 left there is noted and delete --yes reaches it.
				if _, _, err := settleLegacyTelemetryAt(ctx, cfg, legacyData, false, true); err != nil {
					return nil, fmt.Errorf("read telemetry data: %w", err)
				}
			}
			return raw, nil
		case !errors.Is(err, cloudgateway.ErrTelemetryNotRegistered):
			return nil, fmt.Errorf("read telemetry data: %w", err)
		}
		clearTelemetryCloudRegistered(cfg)
	}
	raw, found, err := settleLegacyTelemetryAt(ctx, cfg, legacyData, full, force)
	switch {
	case err != nil:
		return nil, fmt.Errorf("read telemetry data: %w", err)
	case !found:
		// The lane opened, so the server was asked under at least one key.
		return nil, errTelemetryServerHoldsNothing
	}
	return raw, nil
}

// telemetryOwnDelete is `observer telemetry delete --yes` (and POST
// /api/telemetry/delete): delete everything the telemetry server holds for
// this machine. stillOn reports that telemetry is still sending, so the next
// batch starts a new record.
//
// It asks only under a key this machine has a record for; when that record
// was lost, `observer telemetry data --force` notes it again (review R2-N2).
func telemetryOwnDelete(ctx context.Context) (raw json.RawMessage, stillOn bool, err error) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		return nil, false, err
	}
	lane, err := ownTelemetryLaneFor(cfg, true)
	if err != nil {
		return nil, false, err
	}
	// First the record an earlier version left under the device key itself
	// (TEL-S3), then the one under this machine's telemetry key. Neither
	// request creates a record (N1).
	legacyRaw, legacyFound, err := settleLegacyTelemetry(ctx, cfg, legacyDelete, false)
	if err != nil {
		return nil, false, fmt.Errorf("delete telemetry data: %w", err)
	}
	if telemetryCloudRegistered(cfg) {
		raw, err = lane.OwnDelete(ctx)
		switch {
		case err == nil:
			clearTelemetryCloudRegistered(cfg)
			return raw, telemetryShouldStart(cfg), nil
		case !errors.Is(err, cloudgateway.ErrTelemetryNotRegistered):
			return nil, false, fmt.Errorf("delete telemetry data: %w", err)
		}
		clearTelemetryCloudRegistered(cfg)
	}
	if !legacyFound {
		// The lane opened, so the server was asked under at least one key.
		return nil, false, errTelemetryServerHoldsNothing
	}
	return legacyRaw, telemetryShouldStart(cfg), nil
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
	if !config.TelemetryKillSwitchActive() {
		// A record an earlier version left under the device key itself is
		// revoked too, before that key is cleared (TEL-S3).
		if _, _, err := settleLegacyTelemetry(ctx, cfg, legacyRevoke, false); err != nil {
			return fmt.Errorf("revoke the earlier install server-side: %w", err)
		}
	}
	if telemetryCloudRegistered(cfg) && !config.TelemetryKillSwitchActive() {
		lane, err := gw.Telemetry(func() string { return cfg.Telemetry.EffectiveTier() })
		if err != nil {
			return err
		}
		if err := lane.OwnRevoke(ctx); err != nil && !errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
			return fmt.Errorf("revoke the current install server-side: %w", err)
		}
	}
	clearTelemetryCloudRegistered(cfg)
	clearTelemetryLegacyRecord(cfg) // the device key goes: the old record can no longer be reached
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
