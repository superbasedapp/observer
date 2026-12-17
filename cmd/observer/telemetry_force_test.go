//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// telemetry_force_test.go pins review R2-N2 (v1.49.2): the M4 guard rests on
// a local record, so when that record is lost (a changed db_path, a removed
// file) an own action says this machine has no record of sending, reaches no
// server, and offers `observer telemetry data --force`, which asks the server
// under both keys, creates nothing there, and notes each key that holds data
// so `observer telemetry delete --yes` then deletes it. delete itself takes
// no --force: the guard's row for it declares --yes only
// (TestGuardVerbRowsHelpMatchesCobra).

func TestTelemetryOwnActionsForcedAfterALostRecord(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{}
	cfg := keyedHome(t, s, "baseline")
	if err := newKeyedSender(t, cfg).prepare(ctx); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if s.heldCount() != 1 || !telemetryCloudRegistered(cfg) {
		t.Fatalf("after the first send: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}

	// The local record is lost: the server still holds the install.
	clearTelemetryCloudRegistered(cfg)
	n := len(s.requests())
	_, err := telemetryOwnData(ctx, false)
	if !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("data without the record: %v, want errTelemetryNothingHeld", err)
	}
	for _, w := range []string{"no record of sending", "was not asked", "observer telemetry data --force", "observer telemetry delete --yes"} {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("the refusal does not say %q: %v", w, err)
		}
	}
	if strings.Contains(err.Error(), "delete --yes --force") {
		t.Fatalf("the refusal offers a flag delete does not take: %v", err)
	}
	if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("delete without the record: %v, want errTelemetryNothingHeld", err)
	}
	if got := len(s.requests()); got != n {
		t.Fatalf("an unforced own action reached the server: %v", s.requests()[n:])
	}

	// data --force reaches it: the read finds the install and notes it again,
	// so delete --yes deletes it.
	if _, err := telemetryOwnDataAt(ctx, false, true); err != nil {
		t.Fatalf("data --force: %v", err)
	}
	if !telemetryCloudRegistered(cfg) {
		t.Fatal("a forced read that found the install did not note it")
	}
	if telemetryLegacyRecordPending(cfg) {
		t.Fatal("a forced read noted a device-key record the server does not hold")
	}
	if _, _, err := telemetryOwnDelete(ctx); err != nil {
		t.Fatalf("delete --yes after data --force: %v", err)
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) {
		t.Fatalf("after the delete: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}

	// Asked again: delete has no record and does not ask; a forced read gets
	// the server's own answer, that it holds nothing, and creates nothing
	// (no_create).
	n = len(s.requests())
	if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) || !strings.Contains(err.Error(), "was not asked") {
		t.Fatalf("second delete: %v, want the local no-record refusal", err)
	}
	if got := len(s.requests()); got != n {
		t.Fatalf("the second delete reached the server: %v", s.requests()[n:])
	}
	_, err = telemetryOwnDataAt(ctx, false, true)
	if !errors.Is(err, errTelemetryNothingHeld) || strings.Contains(err.Error(), "was not asked") || !strings.Contains(err.Error(), "the telemetry server holds nothing") {
		t.Fatalf("forced data after the delete: %v, want the server's nothing-held answer", err)
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) || telemetryLegacyRecordPending(cfg) {
		t.Fatalf("a forced ask created a record: held %d, registered %v, legacy %v", s.heldCount(), telemetryCloudRegistered(cfg), telemetryLegacyRecordPending(cfg))
	}
}

// TestTelemetryForcedReadNotesBothKeys: with every record lost on a machine
// that sent under v1.49.1's device key and under the telemetry key, data
// --force notes both, and delete --yes then deletes under both keys.
func TestTelemetryForcedReadNotesBothKeys(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{holdUnknown: true} // holds both keys
	cfg := keyedHome(t, s, "off")
	_ = newKeyedSender(t, cfg) // makes the device key
	if telemetryCloudRegistered(cfg) || telemetryLegacyRecordPending(cfg) {
		t.Fatal("setup: a record is noted")
	}
	if _, err := telemetryOwnDataAt(ctx, false, true); err != nil {
		t.Fatalf("data --force: %v", err)
	}
	if !telemetryCloudRegistered(cfg) || !telemetryLegacyRecordPending(cfg) {
		t.Fatalf("after data --force: registered %v, legacy %v; want both noted", telemetryCloudRegistered(cfg), telemetryLegacyRecordPending(cfg))
	}
	if _, _, err := telemetryOwnDelete(ctx); err != nil {
		t.Fatalf("delete --yes: %v", err)
	}
	distinct := map[string]bool{}
	for _, k := range s.keys() {
		distinct[k] = true
	}
	if len(distinct) != 2 {
		t.Fatalf("exchanged keys %v; want the telemetry key and the device key", s.keys())
	}
	if got := strings.Count(strings.Join(s.requests(), ","), "DELETE /v1/telemetry/me"); got != 2 {
		t.Fatalf("%d deletes, want one under each key: %v", got, s.requests())
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) || telemetryLegacyRecordPending(cfg) {
		t.Fatalf("after the delete: held %d, registered %v, legacy %v", s.heldCount(), telemetryCloudRegistered(cfg), telemetryLegacyRecordPending(cfg))
	}
}
