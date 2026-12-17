//go:build !sbo_omit_telemetry

package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// The "collected from" watermark.
//
// The collector derives events from the local capture tables with a
// look-back (internal/telemetry deriveLookback, 72h since TEL-S10), so that
// rows the watchers write late are still counted. Without a lower bound, the
// first pass after telemetry is turned on would also count activity from
// before that moment: time when the person had it turned off, or, on a new
// install, time before the one-time notice was shown.
//
// The watermark is that lower bound: the last moment telemetry was known to
// be NOT permitted (consent off, the loop disabled, the kill switch set), or
// the first start. Derive never looks at activity before it. It lives in a
// small file next to the store, like the install token and the notice
// marker, so it needs no schema change:
//
//	<RFC 3339 UTC time>\n<on|off>\n<tier>\n
//
// The second line is whether telemetry was permitted when the file was last
// written; the third, the consent tier it was permitted at (a record written
// before v1.49.2 has no third line). A daemon that starts permitted after an
// "off" record (or with no record at all) moves the watermark to now; one
// that starts permitted after an "on" record keeps it, so a restart with
// telemetry on throughout loses nothing, unless the tier is now one the
// recorded tier does not admit: a raise, made by any path (the consent
// command, the dashboard switch, a config edit, while the daemon runs or
// not), moves the watermark to now too, so the higher tier covers only
// activity after it and never the look-back before it (v1.49.2 TEL-S10
// ruling).
const telemetryWatermarkFile = "telemetry_collect_from"

func telemetryWatermarkPath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Observer.DBPath), telemetryWatermarkFile)
}

// readTelemetryWatermark returns the stored watermark and whether telemetry
// was permitted when it was written. ok is false when there is no usable
// record.
func readTelemetryWatermark(cfg config.Config) (from time.Time, permitted, ok bool) {
	from, permitted, _, ok = readTelemetryWatermarkRecord(cfg)
	return from, permitted, ok
}

// readTelemetryWatermarkRecord is readTelemetryWatermark plus the tier the
// record was written at ("" when unknown: an older record, or off).
func readTelemetryWatermarkRecord(cfg config.Config) (from time.Time, permitted bool, tier string, ok bool) {
	b, err := os.ReadFile(telemetryWatermarkPath(cfg))
	if err != nil {
		return time.Time{}, false, "", false
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 2 {
		return time.Time{}, false, "", false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(lines[0]))
	if err != nil {
		return time.Time{}, false, "", false
	}
	if len(lines) > 2 {
		tier = strings.TrimSpace(lines[2])
	}
	return t.UTC(), strings.TrimSpace(lines[1]) == "on", tier, true
}

func writeTelemetryWatermark(cfg config.Config, from time.Time, permitted bool, tier string) error {
	state := "off"
	if permitted {
		state = "on"
	}
	body := from.UTC().Format(time.RFC3339) + "\n" + state + "\n"
	if permitted && tier != "" {
		body += tier + "\n"
	}
	p := telemetryWatermarkPath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(body), 0o600)
}

// telemetryMarkNotPermitted records that telemetry is not permitted at now:
// nothing from before now may be collected once it is permitted again.
// Best-effort; a write failure only leaves an older, still valid record.
func telemetryMarkNotPermitted(cfg config.Config, now time.Time) {
	_ = writeTelemetryWatermark(cfg, now, false, "")
}

// telemetryMarkPermitted records that telemetry is permitted at now, at the
// tier tier (the running loop passes the tier in force, after the telemetry
// server's ceiling), and returns the watermark Derive must respect. It moves
// the watermark to now when the last record says telemetry was off, when
// there is no record (first start), or when tier is a raise over the tier
// the record was written at (any move the recorded tier does not admit);
// otherwise the stored watermark stands. A lowering keeps the watermark and
// records the lower tier, so a later raise back moves it: a server ceiling
// that held the tier down and is lifted moves it too (v1.49.2 review R2-N3).
// A record from before v1.49.2 names no tier, so whether this is a raise
// cannot be told: it is read as one (R2-N4), never as no change.
func telemetryMarkPermitted(cfg config.Config, now time.Time, tier string) time.Time {
	from, permitted, was, ok := readTelemetryWatermarkRecord(cfg)
	if ok && permitted && was != "" && telemetrygate.Admits(was, tier) {
		if was != tier {
			_ = writeTelemetryWatermark(cfg, from, true, tier)
		}
		return from
	}
	now = now.UTC().Truncate(time.Second)
	_ = writeTelemetryWatermark(cfg, now, true, tier)
	return now
}
