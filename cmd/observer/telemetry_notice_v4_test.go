//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_notice_v4_test.go pins the v1.49.2 notice bump (operator
// ruling): the notice is version 4, its record follows the version, and an
// install that recorded notice 3 sends nothing until notice 4 is recorded.

func TestTelemetryNoticeIsVersion4(t *testing.T) {
	if telemetryNoticeVersion != 4 {
		t.Fatalf("telemetryNoticeVersion = %d, want 4", telemetryNoticeVersion)
	}
	if telemetryNoticeMarker != "telemetry_notice_v4" {
		t.Fatalf("telemetryNoticeMarker = %q, want telemetry_notice_v4", telemetryNoticeMarker)
	}
	if v := telemetryNoticeFor(config.Config{}).Version; v != telemetryNoticeVersion {
		t.Fatalf("GET /api/telemetry/notice version = %d, want %d (the banner's dismissal key follows it)", v, telemetryNoticeVersion)
	}
}

// TestTelemetryNotice3RecordWaitsForNotice4: a v1.49.1 install recorded
// telemetry_notice_v3. After the upgrade its notice is pending again, the loop
// sends and stages nothing, and once notice 4 is recorded it sends.
func TestTelemetryNotice3RecordWaitsForNotice4(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })

	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
	srv, all, ingest := countingServer(t)
	cfg := gateLoopConfig(t, srv, true)
	dir := telemetryRecordDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	v3 := filepath.Join(dir, "telemetry_notice_v3")
	if err := os.WriteFile(v3, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"+telemetryViaTerminal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !validTelemetryNoticeMarker(v3) {
		t.Fatal("setup: the v3 record is not one a v1.49.1 install wrote")
	}
	if telemetryNoticeRecorded(cfg) {
		t.Fatal("a recorded notice 3 counts as notice 4")
	}
	cfgPath := telemetryLoopConfigFile(t, contract.TierBaseline)
	if got := telemetryDecision(telemetryRunningView(config.Config{Telemetry: cfg.Telemetry}, cfg)).Rule; got != telemetrygate.RuleNoticePending {
		t.Fatalf("rule %s with only notice 3 recorded, want notice_pending", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, cfgPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(3 * time.Second) // about three cycles
	if n := all.Load(); n != 0 {
		t.Fatalf("%d requests left with only notice 3 recorded, want 0", n)
	}
	if n, _ := c.StagedCount(context.Background()); n != 0 {
		t.Fatalf("%d rows staged with only notice 3 recorded, want 0", n)
	}
	recordTelemetryNoticeForTest(t, cfg)
	if !telemetryNoticeRecorded(cfg) {
		t.Fatal("notice 4 not recorded")
	}
	if !waitTelemetry(func() bool { return ingest.Load() > 0 }, 8*time.Second) {
		t.Fatal("no batch after notice 4 was recorded")
	}
	cancel()
	<-done
}
