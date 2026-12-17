//go:build !sbo_omit_telemetry

package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestTelemetryWatermark pins the "collected from" rule: a start with no
// record, or after telemetry was off, moves the watermark to now; a restart
// with telemetry on throughout keeps it.
func TestTelemetryWatermark(t *testing.T) {
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	t0 := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)

	if _, _, ok := readTelemetryWatermark(cfg); ok {
		t.Fatal("a fresh install has a watermark record")
	}
	if got := telemetryMarkPermitted(cfg, t0, "baseline"); !got.Equal(t0) {
		t.Fatalf("first start: watermark = %v, want %v", got, t0)
	}
	// Restart an hour later, telemetry on throughout: the watermark stands.
	if got := telemetryMarkPermitted(cfg, t0.Add(time.Hour), "baseline"); !got.Equal(t0) {
		t.Fatalf("restart while on: watermark = %v, want %v", got, t0)
	}
	// Turned off at t0+2h, back on at t0+5h: nothing before t0+5h.
	telemetryMarkNotPermitted(cfg, t0.Add(2*time.Hour))
	if from, permitted, ok := readTelemetryWatermark(cfg); !ok || permitted || !from.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("after off: record = %v %v %v", from, permitted, ok)
	}
	on := t0.Add(5 * time.Hour)
	if got := telemetryMarkPermitted(cfg, on, "baseline"); !got.Equal(on) {
		t.Fatalf("back on: watermark = %v, want %v", got, on)
	}
	if got := telemetryMarkPermitted(cfg, on.Add(time.Minute), "baseline"); !got.Equal(on) {
		t.Fatalf("next cycle while on: watermark = %v, want %v", got, on)
	}
}

// TestTelemetryWatermarkMovesOnARaise pins the v1.49.2 TEL-S10 ruling: a
// raise between two tiers that are on moves the watermark to the moment it
// is first seen, by whatever path it was made, so the higher tier never
// covers the look-back before the consent; a lowering keeps it, and a raise
// back after a lowering moves it again. A record from before v1.49.2 (no
// tier line) cannot say whether a tier is a raise, so it is read as one
// (review R2-N4).
func TestTelemetryWatermarkMovesOnARaise(t *testing.T) {
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	steps := []struct {
		at   time.Duration
		tier string
		want time.Duration // the watermark, as an offset from t0
	}{
		{0, "error", 0},                              // first start
		{time.Hour, "error", 0},                      // on throughout
		{2 * time.Hour, "baseline", 2 * time.Hour},   // error to baseline: a raise
		{3 * time.Hour, "enrichment", 3 * time.Hour}, // baseline to enrichment
		{4 * time.Hour, "deep", 4 * time.Hour},       // enrichment to deep: another branch
		{5 * time.Hour, "baseline", 4 * time.Hour},   // a lowering keeps it
		{6 * time.Hour, "baseline", 4 * time.Hour},   // on throughout
		{7 * time.Hour, "deep", 7 * time.Hour},       // raised back
	}
	for i, st := range steps {
		if got := telemetryMarkPermitted(cfg, t0.Add(st.at), st.tier); !got.Equal(t0.Add(st.want)) {
			t.Fatalf("step %d (%s at +%v): watermark %v, want %v", i, st.tier, st.at, got, t0.Add(st.want))
		}
	}

	// A record written before v1.49.2: two lines, no tier. A hand edit of
	// the tier before the first 1.49.2 cycle cannot be told from no change,
	// so the watermark moves; after that the record names its tier.
	if err := writeTelemetryWatermark(cfg, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	if got := telemetryMarkPermitted(cfg, t0.Add(time.Hour), "enrichment"); !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("older record: watermark %v, want %v", got, t0.Add(time.Hour))
	}
	if got := telemetryMarkPermitted(cfg, t0.Add(90*time.Minute), "enrichment"); !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("next cycle after the older record was rewritten: watermark %v", got)
	}
	if got := telemetryMarkPermitted(cfg, t0.Add(2*time.Hour), "deep"); !got.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("raise after the older record was rewritten: watermark %v", got)
	}
}
