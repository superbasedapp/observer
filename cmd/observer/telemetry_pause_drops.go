//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// Events the telemetry server's ceiling dropped (v1.49.2 lane TELEM, lead
// ruling on review S-pause).
//
// When the server pauses usage telemetry (its ceiling reads off) or lowers
// it below the local tier, the loop drops the staged events the tier in
// force may not send: they were staged under the person's consent and are
// never sent, because the paused period is not collected afterwards either
// (the "collected from" watermark moves past it). They stay dropped, and the
// loop counts them here, so `observer telemetry show` and the dashboard's
// Settings card can say how many were lost and when. Rows the person's own
// lowering drops are not counted: that is their choice, not a loss.
//
// The count is node-local, in a small file next to the store like the other
// telemetry records, and never sent:
//
//	<count>\n<RFC 3339 UTC time of the last drop>\n
const telemetryPauseDroppedFile = "telemetry_pause_dropped"

func telemetryPauseDroppedPath(cfg config.Config) string {
	return filepath.Join(telemetryRecordDir(cfg), telemetryPauseDroppedFile)
}

// readTelemetryPauseDropped returns how many staged events the server's
// ceiling has dropped on this machine and when it last dropped any (0 and a
// zero time when none, or when the record cannot be read).
func readTelemetryPauseDropped(cfg config.Config) (count int64, last time.Time) {
	b, err := os.ReadFile(telemetryPauseDroppedPath(cfg))
	if err != nil {
		return 0, time.Time{}
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	n, err := strconv.ParseInt(strings.TrimSpace(lines[0]), 10, 64)
	if err != nil || n < 0 {
		return 0, time.Time{}
	}
	if len(lines) > 1 {
		last, _ = time.Parse(time.RFC3339, strings.TrimSpace(lines[1]))
	}
	return n, last
}

// addTelemetryPauseDropped adds n to the count. The loop is its one writer.
func addTelemetryPauseDropped(cfg config.Config, n int64, at time.Time) error {
	if n <= 0 {
		return nil
	}
	have, _ := readTelemetryPauseDropped(cfg)
	body := fmt.Sprintf("%d\n%s\n", have+n, at.UTC().Truncate(time.Second).Format(time.RFC3339))
	path := telemetryPauseDroppedPath(cfg)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		return fmt.Errorf("telemetry: record dropped events: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("telemetry: record dropped events: %w", err)
	}
	return nil
}

// setTelemetryCollectorTierUnderCeiling sets the collector to tier, the
// local tier want as the server's ceiling leaves it, and returns how many
// staged events only the ceiling dropped: rows want still admits but tier
// does not (a pause, or a ceiling below the local tier). Rows want itself
// no longer admits (the person lowered the local tier) are dropped first and
// not counted.
func setTelemetryCollectorTierUnderCeiling(ctx context.Context, collector *telemetry.Collector, want, tier string, logger *slog.Logger) int64 {
	have := collector.Tier()
	if tier == have {
		return 0
	}
	lowering := !telemetrygate.Admits(tier, have)
	if lowering && !telemetrygate.Admits(want, have) {
		if _, err := collector.PurgeAboveTier(ctx, want); err != nil {
			logger.Warn("telemetry: purge on a lower tier failed", "err", err)
		}
	}
	collector.SetTier(tier)
	if !lowering {
		return 0
	}
	n, err := collector.PurgeAboveTier(ctx, tier)
	if err != nil {
		logger.Warn("telemetry: purge on a lower tier failed", "err", err)
		return 0
	}
	if telemetrygate.Admits(tier, want) {
		return 0 // the local tier's own move; the ceiling dropped nothing
	}
	return n
}
