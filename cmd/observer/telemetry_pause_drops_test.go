//go:build !sbo_omit_telemetry

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// ceilingOnlySender answers the consent ceiling and nothing else.
type ceilingOnlySender struct{ ceiling string }

func (s ceilingOnlySender) prepare(context.Context) error { return nil }
func (s ceilingOnlySender) maxTier(context.Context) (string, bool) {
	return s.ceiling, true
}

func (s ceilingOnlySender) send(context.Context, *contract.Envelope) (*telemetry.IngestResponse, error) {
	return nil, nil
}

// TestTelemetryServerPauseDropsAreCounted pins the lead's ruling on review S3
// (v1.49.2): a server pause still drops the staged events that were not sent
// yet, but the loop counts them, and the count reaches `observer telemetry
// show` and the dashboard's Settings card. Rows the person's own lowering
// drops are not counted.
func TestTelemetryServerPauseDropsAreCounted(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(telemetryServer.reset)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierBaseline
	cfg.Telemetry.Enabled = true

	newStaged := func(t *testing.T, tier string) (*telemetry.Collector, int) {
		t.Helper()
		c := telemetry.NewCollector(telemetryStoreFor(telemetryLoopTestDB(t)), telemetry.CollectorConfig{Tier: tier, ClientVersion: "test"})
		if _, err := c.Derive(ctx); err != nil {
			t.Fatal(err)
		}
		n, _ := c.StagedCount(ctx)
		if n == 0 {
			t.Fatal("setup: nothing staged")
		}
		return c, n
	}
	recordTelemetryNoticeForTest(t, cfg)
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	t.Setenv(config.KillSwitchEnv, "")
	facts, dec := telemetryLocalDecision(cfg)
	if !dec.On {
		t.Fatalf("setup: telemetry is not on locally: %s", dec.Rule)
	}

	// The person lowers their own tier: dropped, not counted.
	c, _ := newStaged(t, contract.TierBaseline)
	paused := false
	if got := setTelemetryCollectorTierUnderCeiling(ctx, c, contract.TierOff, contract.TierOff, logger); got != 0 {
		t.Errorf("the person's own lowering counted %d dropped events, want 0", got)
	}
	if n, _ := readTelemetryPauseDropped(cfg); n != 0 {
		t.Fatalf("count after the person's own lowering = %d, want 0", n)
	}

	// The server pauses: every staged event is dropped and counted.
	c, staged := newStaged(t, contract.TierBaseline)
	before := time.Now().UTC().Truncate(time.Second)
	if telemetryCeilingStep(ctx, cfg, ceilingOnlySender{ceiling: contract.TierOff}, c, facts, contract.TierBaseline, &paused, logger) {
		t.Fatal("the ceiling step allowed a cycle while the server paused")
	}
	if n, _ := c.StagedCount(ctx); n != 0 {
		t.Errorf("staged after the pause = %d, want 0 (still dropped)", n)
	}
	n, at := readTelemetryPauseDropped(cfg)
	if n != int64(staged) || at.Before(before) {
		t.Fatalf("count = %d at %v, want %d at or after %v", n, at, staged, before)
	}
	// A second paused cycle drops nothing more.
	telemetryCeilingStep(ctx, cfg, ceilingOnlySender{ceiling: contract.TierOff}, c, facts, contract.TierBaseline, &paused, logger)
	if again, _ := readTelemetryPauseDropped(cfg); again != n {
		t.Errorf("count after a second paused cycle = %d, want %d", again, n)
	}

	// Another pause adds to the count.
	telemetryServer.reset()
	paused = false
	c2, staged2 := newStaged(t, contract.TierBaseline)
	telemetryCeilingStep(ctx, cfg, ceilingOnlySender{ceiling: contract.TierOff}, c2, facts, contract.TierBaseline, &paused, logger)
	total, _ := readTelemetryPauseDropped(cfg)
	if total != n+int64(staged2) {
		t.Fatalf("count after a second pause = %d, want %d", total, n+int64(staged2))
	}

	// The settings view (the Settings card) and `telemetry show` carry it.
	view := telemetrySettingsFor(cfg)
	if view.PauseDropped != total || view.PauseDroppedAt == "" {
		t.Errorf("settings view: pause_dropped %d at %q, want %d and a time", view.PauseDropped, view.PauseDroppedAt, total)
	}
	var out bytes.Buffer
	printTelemetryShow(&out, cfg, view, nil, false)
	if !strings.Contains(out.String(), "dropped:") || !strings.Contains(out.String(), "staged events not sent: the telemetry server paused or limited usage telemetry") {
		t.Errorf("telemetry show does not report the dropped events:\n%s", out.String())
	}
	view.PauseDropped, view.PauseDroppedAt = 0, ""
	out.Reset()
	printTelemetryShow(&out, cfg, view, nil, false)
	if strings.Contains(out.String(), "dropped:") {
		t.Errorf("telemetry show reports dropped events when there are none:\n%s", out.String())
	}
}
