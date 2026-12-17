//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_legacykey.go removes what an earlier version sent under the
// device key itself (v1.49.2 TEL-S3). Up to v1.49.1 the cloud telemetry lane
// signed with the SuperBased Cloud device key, so the telemetry server held
// the same key thumbprint as a sign-in on that machine. v1.49.2 signs with a
// key derived from it (cloudclient.telemetryDevice), and the old record is
// deleted the next time telemetry runs (the sender's prepare) or on
// `observer telemetry delete --yes`. Until then `consent off` withdraws it,
// reset-id revokes it, and `observer telemetry data` shows it, as v1.49.1
// did. telemetry_cloud_registered_v1 (telemetry_gate.go) says a record is
// still to be removed; only then is the device key sent to the telemetry
// server, so a machine that never sent with an earlier version never shows
// it there.

// markTelemetryLegacyRecord notes that the server holds a record under the
// device key itself (a forced read found one): the next telemetry run deletes
// it before anything is sent under the telemetry key. Fail-soft.
func markTelemetryLegacyRecord(cfg config.Config, now time.Time) {
	if telemetryLegacyRecordPending(cfg) {
		return
	}
	_ = writeTelemetryRecord(cfg, telemetryLegacyRegisteredFile, now.UTC().Format(time.RFC3339)+"\n")
}

// legacyTelemetry is the lane on the record under the device key itself.
type legacyTelemetry interface {
	OwnData(ctx context.Context, full bool) (json.RawMessage, error)
	OwnDelete(ctx context.Context) (json.RawMessage, error)
	OwnWithdraw(ctx context.Context) error
	OwnRevoke(ctx context.Context) error
}

// openLegacyTelemetry opens that lane at the configured endpoint. A var so
// tests can stand in a server.
var openLegacyTelemetry = func(cfg config.Config) (legacyTelemetry, error) {
	gw, err := cloudgateway.Open(cloudgateway.Options{
		CredDir: cloudCredDir(cfg),
		BaseURL: trimRight(cfg.Telemetry.EffectiveEndpoint(), "/"),
	})
	if err != nil {
		return nil, fmt.Errorf("telemetry: open cloud gateway: %w", err)
	}
	return gw.LegacyTelemetry()
}

// Actions on the old record.
type legacyTelemetryAct int

const (
	legacyDelete legacyTelemetryAct = iota
	legacyWithdraw
	legacyRevoke
	legacyData
)

// legacyTelemetryGone reports a refusal that means the server holds nothing
// reachable under the old key: none at all, or a revoked install (it can no
// longer be reached and ages out).
func legacyTelemetryGone(err error) bool {
	if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
		return true
	}
	status, code, ok := cloudgateway.TelemetryErrorCode(err)
	return ok && status == http.StatusForbidden && code == "install_revoked"
}

// settleLegacyTelemetry runs act on the record an earlier version left under
// the device key itself, when one is still to be removed. found reports that
// the server answered for it; raw is its answer (data, delete). The record
// file is removed once the record is gone: after a delete or revoke, or when
// the server holds nothing under the old key. A withdraw keeps it: the
// record is still to be deleted.
func settleLegacyTelemetry(ctx context.Context, cfg config.Config, act legacyTelemetryAct, full bool) (raw json.RawMessage, found bool, err error) {
	return settleLegacyTelemetryAt(ctx, cfg, act, full, false)
}

// settleLegacyTelemetryAt is settleLegacyTelemetry; force asks the server
// even when this machine holds no record of a pending one: `observer
// telemetry data --force` after the local record was lost (a changed
// db_path, a removed file; v1.49.2 review R2-N2). Only then is the device key
// sent to the telemetry server without a record of an earlier send, and only
// on the person's own command. A forced read that finds a record notes it, so
// `observer telemetry delete --yes` and the next telemetry run delete it
// (TEL-S3).
func settleLegacyTelemetryAt(ctx context.Context, cfg config.Config, act legacyTelemetryAct, full, force bool) (raw json.RawMessage, found bool, err error) {
	if !force && !telemetryLegacyRecordPending(cfg) {
		return nil, false, nil
	}
	lane, err := openLegacyTelemetry(cfg)
	if err == nil {
		switch act {
		case legacyDelete:
			raw, err = lane.OwnDelete(ctx)
		case legacyWithdraw:
			err = lane.OwnWithdraw(ctx)
		case legacyRevoke:
			err = lane.OwnRevoke(ctx)
		case legacyData:
			raw, err = lane.OwnData(ctx, full)
		}
	}
	switch {
	case err == nil:
		if act == legacyDelete || act == legacyRevoke {
			clearTelemetryLegacyRecord(cfg)
		} else if force {
			markTelemetryLegacyRecord(cfg, time.Now())
		}
		return raw, true, nil
	case legacyTelemetryGone(err):
		clearTelemetryLegacyRecord(cfg)
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("telemetry: the record an earlier version sent under this machine's device key: %w", err)
	}
}
