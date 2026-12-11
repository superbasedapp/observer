package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// buildTelemetryCollector constructs the W2 telemetry collector + loop for
// the daemon. It mirrors buildOTelExporter's posture exactly: constructed
// only when [telemetry] enabled = true (the second consent key after the
// tier), a construction failure is WARN-only and never blocks the daemon
// (P1), and it opens its OWN DB handle (the returned cleanup closes it).
//
// Returns (nil, false, nil) whenever telemetryDecision says off (tier off,
// loop disabled, the OBSERVER_TELEMETRY kill switch, a SuperBased Cloud
// sign-in without a recorded consent, or the notice not yet recorded): no
// collector, no goroutine, no network call, nothing staged.
func buildTelemetryCollector(ctx context.Context, configPath string) (c *telemetry.Collector, cleanup func(), enabled bool, err error) {
	cleanup = func() {}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return nil, cleanup, false, fmt.Errorf("load config: %w", err)
	}
	if !telemetryShouldStart(cfg) {
		// Not permitted at this start: nothing from before now may be
		// collected once it is turned on (the "collected from" watermark).
		telemetryMarkNotPermitted(cfg, time.Now())
		return nil, cleanup, false, nil
	}
	database, err := db.Open(ctx, db.Options{Path: cfg.Observer.DBPath})
	if err != nil {
		return nil, cleanup, false, fmt.Errorf("open db %s: %w", cfg.Observer.DBPath, err)
	}
	cleanup = func() { _ = database.Close() }
	collector := telemetry.NewCollector(database, telemetry.CollectorConfig{
		Tier:          cfg.Telemetry.EffectiveTier(),
		ClientVersion: version,
		BatchInterval: time.Duration(cfg.Telemetry.BatchIntervalSeconds) * time.Second,
		MaxBatchBytes: cfg.Telemetry.MaxBatchBytes,
		Nudge:         loadTelemetryNudgeRules(cfg),
	})
	collector.SetCollectFrom(telemetryMarkPermitted(cfg, time.Now()))
	return collector, cleanup, true, nil
}

// runTelemetryLoop drives the plan §D2/D3 batch cadence: derive + stage on
// every tick, build a size-capped envelope, POST it, ack the watermark.
// Backoff on failure (1m→2m→…→1h cap); the server's consent ceiling can
// only downgrade the tier. Never returns an error: a failing telemetry rail
// must never cancel the daemon (P1).
func runTelemetryLoop(ctx context.Context, collector *telemetry.Collector, cfg config.Config, configPath string, logger *slog.Logger) error {
	base := time.Duration(cfg.Telemetry.BatchIntervalSeconds) * time.Second
	if base <= 0 {
		base = 15 * time.Minute
	}
	timer := time.NewTimer(jitterInterval(base))
	defer timer.Stop()

	if ep := cfg.Telemetry.ResolveEndpoint(); ep.Warning != "" {
		logger.Warn("telemetry: "+ep.Warning, "endpoint", ep.URL, "source", ep.Source)
	} else if ep.Source != config.TelemetryEndpointSourceDefault {
		logger.Info("telemetry: endpoint override in force", "endpoint", ep.URL, "source", ep.Source)
	}
	sender, err := newTelemetrySender(cfg, telemetryLiveConsent(configPath, cfg, collector), collector, logger)
	if err != nil {
		// P1: a broken rail never cancels the daemon; it just stays quiet.
		logger.Warn("telemetry: no sender; rail idle", "err", err)
		return nil
	}
	backoff := telemetryInitialBackoff
	// lastDisk is the consent the config file last said (tier, or off while
	// [telemetry] enabled = false). A change on disk — `observer telemetry
	// consent`, the dashboard switch, `enable`/`disable` — applies on the
	// next cycle in either direction, with no restart.
	lastDisk := collector.Tier()
	// stopped is the resume key while the server's last answer told this
	// install to stop (403, 410: telemetry.ErrServerStop); "" while sending.
	// Nothing is collected or sent until the key changes (the person changed
	// the consent or the config) or the daemon restarts (TEL-S4).
	stopped := ""

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		timer.Reset(jitterInterval(base))

		// The one decision (telemetry_gate.go, internal/telemetrygate), on
		// the config as it is on disk now: the kill switch (hard stop, fail
		// closed), the loop switch and tier, a SuperBased Cloud sign-in
		// without a recorded consent, and the notice not yet recorded all
		// stop this cycle before anything is derived, staged or sent. A
		// config that cannot be read stops it too.
		disk, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			telemetryMarkNotPermitted(cfg, time.Now())
			continue
		}
		view := telemetryRunningView(disk, cfg)
		dec := telemetryDecision(view)
		// Consent changed on disk since the last cycle (`observer telemetry
		// consent`, the dashboard switch, `enable`/`disable`): apply it
		// BEFORE anything is derived or staged. A lowering also drops staged
		// rows the lower tier may not emit (the same semantics as the CLI
		// downgrade and the server ceiling below). A raise needed no server
		// step here: the consent act already recorded it with the server.
		lastDisk = applyDiskTelemetryConsent(ctx, collector, disk, lastDisk, logger)
		if !dec.On || collector.Tier() == contract.TierOff {
			telemetryMarkNotPermitted(cfg, time.Now())
			continue // nothing may be derived, staged or sent
		}
		resume := telemetryResumeKey(view)
		if stopped != "" {
			if resume == stopped {
				telemetryMarkNotPermitted(cfg, time.Now())
				continue
			}
			stopped = ""
			backoff = telemetryInitialBackoff
			logger.Info("telemetry: consent or config changed since the server asked to stop; sending again")
		}
		// Permitted this cycle: after an off period (kill switch lifted in
		// a running daemon) this moves the watermark to now.
		collector.SetCollectFrom(telemetryMarkPermitted(cfg, time.Now()))
		// Server consent ceiling (plan §D2/§F3): GET /v1/consent/config
		// returns max_tier — the HIGHEST tier the server admits right now
		// (the live reporter seed sets org tier_policy = highest-allowed).
		// Semantics, fixed 2026-09-26: compare the LOCAL tier against the
		// ceiling and downgrade when local EXCEEDS it. The earlier form
		// inverted this (it skipped sending unless the local tier covered
		// the ceiling), so a usage-tier client against a deep-ceiling
		// server never sent a batch. A fetched downgrade is applied to the
		// collector (derive re-gates immediately) and purges staged rows
		// the new tier may not emit — the CLI downgrade path's semantics.
		if maxTier, ok := sender.maxTier(ctx); ok {
			if down := clampTierToCeiling(collector.Tier(), maxTier); down != collector.Tier() {
				logger.Warn("telemetry: server consent ceiling downgrades the local tier",
					"local", collector.Tier(), "max_tier", maxTier)
				collector.SetTier(down)
				if _, err := collector.PurgeAboveTier(ctx, down); err != nil {
					logger.Warn("telemetry: purge on server downgrade failed", "err", err)
				}
				if down == contract.TierOff {
					continue // nothing may be emitted this cycle
				}
			}
		}
		// Identity + server-side tier sync (cloud lane: exchange, adopt the
		// device-derived install id, make the server hold the local tier).
		if err := sender.prepare(ctx); err != nil {
			if errors.Is(err, telemetry.ErrServerStop) {
				stopped = resume
				logger.Warn("telemetry: the server asked this install to stop; nothing is sent until the consent or config changes or the daemon restarts", "err", err)
				continue
			}
			backoff = telemetryNextBackoff(backoff)
			logger.Warn("telemetry: prepare failed; backing off", "err", err, "backoff", backoff)
			timer.Reset(backoff)
			continue
		}
		if _, err := collector.Derive(ctx); err != nil {
			logger.Warn("telemetry: derive failed", "err", err)
			continue
		}
		// BuildEnvelope reads the durable ack watermark itself, so acked
		// rows are never re-selected (W2.1: each event uploads at most
		// once; the server dedupes on batch_uuid for crash-replay).
		env, batchEnd, err := collector.BuildEnvelope(ctx)
		if err != nil {
			logger.Warn("telemetry: build envelope failed", "err", err)
			continue
		}
		if env == nil {
			backoff = time.Minute
			continue
		}
		acc, err := sender.send(ctx, env)
		if err != nil {
			// Permanent rejection (bad_schema / unknown_version): drop the
			// batch through the watermark so it is never retried — otherwise
			// a rejected batch retries hourly forever (W2.1 review found
			// the loop never honored the documented drop). 429/401/403 and
			// 5xx are transient: back off and retry the same rows.
			if errors.Is(err, telemetry.ErrServerStop) {
				stopped = resume
				logger.Warn("telemetry: the server asked this install to stop; nothing is sent until the consent or config changes or the daemon restarts", "err", err)
				continue
			}
			if errors.Is(err, contract.ErrBadSchema) || errors.Is(err, contract.ErrUnknownVersion) {
				acked, _ := collector.LastAckSeq(ctx)
				if n, derr := collector.DropThrough(ctx, acked, batchEnd); derr != nil {
					logger.Warn("telemetry: drop rejected batch failed", "err", derr)
				} else if n > 0 {
					logger.Warn("telemetry: batch permanently rejected; dropped", "events", n, "err", err)
				}
				// A 4xx is not answered by retrying every minute: the next
				// batch waits twice as long, to the 1h cap (TEL-S4).
				backoff = telemetryNextBackoff(backoff)
				timer.Reset(backoff)
				continue
			}
			// Backoff doubles to a 1h cap; everything transient retries.
			backoff = telemetryNextBackoff(backoff)
			logger.Warn("telemetry: send failed; backing off", "err", err, "backoff", backoff)
			timer.Reset(backoff)
			continue
		}
		backoff = time.Minute
		if err := collector.Ack(ctx, acc.LastSeq); err != nil {
			logger.Warn("telemetry: ack failed", "err", err)
			continue
		}
	}
}

// telemetryResumeKey is what a stop answer waits on: the tier and switch on
// disk, the recorded consent and the endpoint. A change to any of them is
// the person's act, so a stopped loop tries again.
func telemetryResumeKey(view config.Config) string {
	r := readTelemetryConsentReceipt(view)
	return strings.Join([]string{
		view.Telemetry.EffectiveTier(),
		strconv.FormatBool(view.Telemetry.Enabled),
		r.Tier,
		r.At.UTC().Format(time.RFC3339),
		view.Telemetry.ResolveEndpoint().URL,
	}, "|")
}

// telemetryInitialBackoff is the first send-failure backoff; it doubles to
// the 1h cap. A var so tests can shorten the cadence.
var telemetryInitialBackoff = time.Minute

// telemetryNextBackoff doubles a backoff while it is under an hour (so the
// longest wait is the first doubling past one hour).
func telemetryNextBackoff(b time.Duration) time.Duration {
	if b < time.Hour {
		return b * 2
	}
	return b
}

// telemetryLiveConsent is the cloud lane's consent source, asked before every
// request it makes: the collector's tier while telemetryDecision, re-read
// from the config on disk, says on; off otherwise (including a config that
// cannot be read).
func telemetryLiveConsent(configPath string, running config.Config, collector *telemetry.Collector) func() string {
	return func() string {
		disk, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil || !telemetryDecision(telemetryRunningView(disk, running)).On {
			return contract.TierOff
		}
		return collector.Tier()
	}
}

// telemetryLoadToken reads the stored install token ("" when absent — the
// server rejects unregistered ingests and the loop backs off honestly).
// Trimmed: the token file is written with a trailing newline, and a raw
// newline inside an Authorization header makes net/http refuse the request
// outright ("invalid header field value"), so every batch would fail
// forever instead of being retried or dropped.
func telemetryLoadToken(cfg config.Config) string {
	p := telemetryTokenPath(cfg)
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// fetchConsentFloor fetches GET /v1/consent/config with the install token.
// ok is false on any failure (floor unknown → local tier rules, fail-soft).
func fetchConsentFloor(ctx context.Context, cfg config.Config) (string, bool) {
	req, err := httpNewRequest(ctx, http.MethodGet,
		trimRight(cfg.Telemetry.EffectiveEndpoint(), "/")+"/v1/consent/config", telemetryLoadToken(cfg))
	if err != nil {
		return "", false
	}
	resp, err := httpClient().Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var out struct {
		MaxTier    string `json:"max_tier"`
		KillSwitch bool   `json:"kill_switch"`
	}
	if err := jsonNewDecoder(resp.Body).Decode(&out); err != nil {
		return "", false
	}
	if out.KillSwitch {
		return "off", true
	}
	return out.MaxTier, out.MaxTier != ""
}

// httpNewRequest / jsonNewDecoder are thin indirections kept only to make
// this file's dependencies explicit.
func httpNewRequest(ctx context.Context, method, url, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func jsonNewDecoder(r io.Reader) *json.Decoder { return json.NewDecoder(r) }

func trimRight(s, cutset string) string { return strings.TrimRight(s, cutset) }

// clampTierToCeiling is the tier to run at under the server's max_tier
// ceiling: telemetrygate.Clamp intersects the two and never adopts the
// ceiling (TEL-4). The local spelling is kept when the answer means the
// same tier (legacy "usage" is baseline), so no false downgrade is logged.
func clampTierToCeiling(local, maxTier string) string {
	down := telemetrygate.Clamp(local, maxTier)
	if contract.EffectiveTier(down) == contract.EffectiveTier(local) {
		return local
	}
	return down
}

// applyDiskTelemetryConsent applies the consent the config file says (the
// tier, or off while [telemetry] enabled = false) when it changed since
// lastDisk, and returns what the file says now. A lowering also drops staged
// rows the lower tier may not emit. A server ceiling that lowered the
// collector is kept until the file itself changes again.
func applyDiskTelemetryConsent(ctx context.Context, collector *telemetry.Collector, disk config.Config, lastDisk string, logger *slog.Logger) string {
	want := disk.Telemetry.EffectiveTier()
	if !disk.Telemetry.Enabled {
		want = contract.TierOff
	}
	if want == lastDisk || want == collector.Tier() {
		return want
	}
	// The new tier does not admit the old one (a lowering, or a move
	// between deep and enrichment): drop staged rows it may not emit.
	lowered := !telemetrygate.Admits(want, collector.Tier())
	logger.Info("telemetry: consent changed while running", "from", collector.Tier(), "to", want)
	collector.SetTier(want)
	if lowered {
		if _, err := collector.PurgeAboveTier(ctx, want); err != nil {
			logger.Warn("telemetry: purge on consent downgrade failed", "err", err)
		}
	}
	return want
}
