//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"errors"
	"testing"
)

// TestTelemetryOwnActionsReachNoServerWithoutARegistration pins the v1.49.2
// review's M4 guard: a telemetry server older than 1.49.2 ignores no_create,
// so an own action on a machine with no registration of its own must not
// reach the server at all, telemetry on or not. The fake server here
// registers every key it is asked to exchange, as such a server would.
func TestTelemetryOwnActionsReachNoServerWithoutARegistration(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{ignoreNoCreate: true}
	cfg := keyedHome(t, s, "baseline") // telemetry on, nothing sent yet
	if telemetryCloudRegistered(cfg) || telemetryLegacyRecordPending(cfg) {
		t.Fatal("the fresh home already records a registration")
	}

	if _, err := telemetryOwnData(ctx, false); !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("data: %v, want errTelemetryNothingHeld", err)
	}
	if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("delete: %v, want errTelemetryNothingHeld", err)
	}
	if v, err := telemetryLinkStatus(ctx, cfg); err != nil || v.Linked {
		t.Fatalf("link status: %+v, %v", v, err)
	}
	if _, err := telemetryLinkLeave(ctx, cfg); !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("link leave: %v, want errTelemetryNothingHeld", err)
	}
	if _, err := telemetryLinkRemove(ctx, cfg, "inst-other"); err == nil {
		t.Fatal("link remove of a machine in no group succeeded")
	}
	if st, err := telemetryViewList(ctx, cfg); err != nil || len(st.Tokens) != 0 {
		t.Fatalf("view-token ls: %+v, %v", st, err)
	}
	if _, err := telemetryViewCreate(ctx, cfg, "self", 0); !errors.Is(err, errTelemetryViewNothingYet) {
		t.Fatalf("view-token create: %v, want errTelemetryViewNothingYet", err)
	}
	if _, n, err := telemetryViewRevoke(ctx, cfg, ""); err != nil || n != 0 {
		t.Fatalf("view-token revoke --all: %d, %v", n, err)
	}

	if keys := s.keys(); len(keys) != 0 {
		t.Fatalf("an own action exchanged %d key(s) with a server that ignores no_create: %v", len(keys), s.requests())
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) {
		t.Fatalf("a record was created: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}
}
