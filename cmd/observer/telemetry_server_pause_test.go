//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// TestRunTelemetryLoopResumesAfterServerPause pins node e2e finding F3
// (v1.49.2): the telemetry server paused usage telemetry (its consent
// ceiling read off), the daemon stopped sending, and after the server lifted
// the pause the daemon never asked again, so it sent nothing until it was
// restarted, while every status surface still said "on". The loop must ask
// the server every cycle, send nothing while the ceiling is off, resume on
// its own once the ceiling lifts, and the dashboard's status must show the
// pause and then the resumed state.
func TestRunTelemetryLoopResumesAfterServerPause(t *testing.T) {
	t.Cleanup(telemetryServer.reset)
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
		Tier: contract.TierBaseline, ClientVersion: "test",
	})

	var ceiling atomic.Value
	ceiling.Store(contract.TierOff)
	var asks, sends atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/consent/config":
			asks.Add(1)
			_, _ = w.Write([]byte(`{"max_tier":"` + ceiling.Load().(string) + `","kill_switch":false}`))
		case "/v1/ingest":
			sends.Add(1)
			_, _ = w.Write([]byte(`{"accepted":1,"last_seq":1,"duplicate":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierBaseline
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	cfg.Telemetry.BatchIntervalSeconds = 1
	recordTelemetryNoticeForTest(t, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, telemetryLoopConfigFile(t, contract.TierBaseline), logger)
	}()
	t.Cleanup(func() { cancel(); <-done })

	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Paused: the loop asks, records the pause, and sends nothing.
	waitFor("the first ceiling answer", func() bool { f, _ := telemetryServer.get(); return f.Checked })
	firstAsks := asks.Load()
	waitFor("a second ask while paused", func() bool { return asks.Load() > firstAsks })
	if got := sends.Load(); got != 0 {
		t.Fatalf("sent %d batches while the server's ceiling was off, want 0", got)
	}
	paused := telemetrySettingsFor(cfg)
	if paused.Active || !paused.LocalActive {
		t.Errorf("paused: active = %v, local_active = %v; want false, true", paused.Active, paused.LocalActive)
	}
	if paused.Rule != string(telemetrygate.RulePausedByServer) || !paused.Server.Paused {
		t.Errorf("paused: rule = %q, server = %+v; want %q and paused", paused.Rule, paused.Server, telemetrygate.RulePausedByServer)
	}
	if paused.EffectiveTier != contract.TierOff || paused.Server.CheckedAt == "" {
		t.Errorf("paused: effective tier = %q, checked_at = %q; want off and a time", paused.EffectiveTier, paused.Server.CheckedAt)
	}
	if !strings.Contains(paused.Reason, "paused") {
		t.Errorf("paused: reason %q does not say paused", paused.Reason)
	}
	if got := c.Tier(); got != contract.TierOff {
		t.Errorf("paused: collector tier = %q, want off", got)
	}

	// The server lifts the pause: the loop resumes with no restart.
	ceiling.Store(contract.TierBaseline)
	waitFor("a send after the pause was lifted", func() bool { return sends.Load() > 0 })
	resumed := telemetrySettingsFor(cfg)
	if !resumed.Active || resumed.Server.Paused || resumed.EffectiveTier != contract.TierBaseline {
		t.Errorf("resumed: active = %v, server = %+v, effective tier = %q; want on, not paused, baseline",
			resumed.Active, resumed.Server, resumed.EffectiveTier)
	}
	if got := c.Tier(); got != contract.TierBaseline {
		t.Errorf("resumed: collector tier = %q, want baseline", got)
	}
}

// TestRunTelemetryLoopLiftedCeilingMovesTheWatermark pins review R2-N3
// (v1.49.2): the "collected from" watermark is recorded at the tier in force,
// after the server's ceiling. A ceiling that held a deep consent down to
// baseline and is then lifted is a raise, so the watermark moves and the
// deep tier covers nothing from the limited period.
func TestRunTelemetryLoopLiftedCeilingMovesTheWatermark(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	t.Cleanup(telemetryServer.reset)
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
		Tier: contract.TierDeep, ClientVersion: "test",
	})

	var ceiling atomic.Value
	ceiling.Store(contract.TierBaseline)
	var asks atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/consent/config":
			asks.Add(1)
			_, _ = w.Write([]byte(`{"max_tier":"` + ceiling.Load().(string) + `","kill_switch":false}`))
		case "/v1/ingest":
			_, _ = w.Write([]byte(`{"accepted":1,"last_seq":1,"duplicate":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierDeep
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	cfg.Telemetry.BatchIntervalSeconds = 1
	recordTelemetryNoticeForTest(t, cfg)
	if err := writeTelemetryConsentReceipt(cfg, contract.TierDeep, telemetryViaConsent, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A watermark from well before, at deep: the ceiling's lowering keeps
	// it, its lift must move it.
	t0 := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	if err := writeTelemetryWatermark(cfg, t0, true, contract.TierDeep); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, telemetryLoopConfigFile(t, contract.TierDeep), slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() { cancel(); <-done })
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	record := func() (time.Time, string) {
		from, _, was, _ := readTelemetryWatermarkRecord(cfg)
		return from, was
	}

	waitFor("the limited tier recorded", func() bool { _, was := record(); return was == contract.TierBaseline })
	if from, _ := record(); !from.Equal(t0) {
		t.Fatalf("the ceiling's lowering moved the watermark to %v, want %v kept", from, t0)
	}
	lifted := time.Now().UTC().Truncate(time.Second)
	ceiling.Store(contract.TierDeep)
	waitFor("the lifted tier recorded", func() bool { _, was := record(); return was == contract.TierDeep })
	if from, _ := record(); from.Before(lifted) {
		t.Fatalf("after the ceiling lifted the watermark is %v, before the lift at %v: deep would cover the limited period", from, lifted)
	}
	if asks.Load() == 0 {
		t.Fatal("the server was never asked")
	}
}
