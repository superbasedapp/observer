package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// Bounds for the staging table (plan §D2: bounded local staging,
// drop-oldest with an honest dropped counter). MaxStagedEvents is the hard
// row ceiling; StagedMaxAge is the age ceiling. Both are enforced on every
// insert (the store's Stage, given stageBounds), and the number of events
// evicted by the bounds is added to telemetry_state.dropped_count so the gap
// ships in batch_meta.
const (
	MaxStagedEvents = 10000
	StagedMaxAge    = 72 * time.Hour
)

// Collector derives and stages telemetry events from the node's own DB and
// drains them in bounded batches. Construct with NewCollector; the zero
// value is not usable.
type Collector struct {
	// collectFrom is the "collected from" watermark (SetCollectFrom).
	collectFrom time.Time
	// inApp is the in-app-launched session set loaded per Derive pass (launch.go).
	inApp map[string]bool
	// store is the database seam (seam.go): every SQL statement runs there.
	store Store
	// cfg is the resolved [telemetry] config snapshot.
	cfg CollectorConfig
	// now is the clock seam (tests).
	now func() time.Time
	// newUUID mints batch UUIDs (tests stub it for determinism).
	newUUID func() string
}

// CollectorConfig is the collector's resolved configuration — the validated
// subset of config.TelemetryConfig the daemon passes in.
type CollectorConfig struct {
	// Tier is the effective consent tier (already normalized via
	// config.TelemetryConfig.EffectiveTier).
	Tier string
	// ClientVersion is the running observer version (envelope field).
	ClientVersion string
	// BatchInterval is the target cadence; the collector jitters ±10%
	// around it and fires early when staged bytes reach MaxBatchBytes.
	BatchInterval time.Duration
	// MaxBatchBytes is the compressed-payload cap (plan §D3: ~256 KB).
	MaxBatchBytes int
	// Nudge is the segment classifier's signature (Step 5.6). The zero value
	// means DefaultNudgeRules; the daemon passes the defaults merged with the
	// local rules file (LoadNudgeRules).
	Nudge NudgeRules
}

// NewCollector builds a collector over the node's database seam
// (internal/store.NewTelemetryStore). It never mutates schema: the migrations
// own telemetry_staged/telemetry_state.
func NewCollector(store Store, cfg CollectorConfig) *Collector {
	return &Collector{
		store:   store,
		cfg:     cfg,
		now:     time.Now,
		newUUID: randomUUID,
	}
}

// SetNow overrides the clock (tests).
func (c *Collector) SetNow(now func() time.Time) { c.now = now }

// Tier reports the collector's CURRENT consent tier. It diverges from the
// configured tier when the loop applies the server's consent ceiling as a
// live downgrade (SetTier); derive gating reads it on every pass.
func (c *Collector) Tier() string { return c.cfg.Tier }

// SetCollectFrom sets the "collected from" watermark: Derive ignores local
// activity from before t (and sessions that began before it). The daemon
// sets it to the last moment telemetry was known to be off, so turning
// telemetry on never counts time when it was off. The zero value means no
// lower bound beyond the derive lookback (deriveLookback, 72h).
func (c *Collector) SetCollectFrom(t time.Time) { c.collectFrom = t.UTC() }

// CollectFrom returns the watermark set by SetCollectFrom.
func (c *Collector) CollectFrom() time.Time { return c.collectFrom }

// SetTier applies a runtime tier change. Used by the loop for the server's
// consent ceiling (max_tier is the HIGHEST admitted tier — plan §F3); the
// same semantics as the CLI downgrade path apply, so the caller purges
// staged rows the new tier may not emit (PurgeAboveTier).
func (c *Collector) SetTier(tier string) { c.cfg.Tier = tier }

// StagedCount reports how many events currently wait in the staging table
// (including already-acked rows awaiting the bounds' 72h expiry — the send
// watermark, not deletion, decides what ships).
func (c *Collector) StagedCount(ctx context.Context) (int, error) {
	n, err := c.store.StagedCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("telemetry.StagedCount: %w", err)
	}
	return n, nil
}

// SetUUIDFunc overrides the batch-UUID source (tests).
func (c *Collector) SetUUIDFunc(f func() string) { c.newUUID = f }

// randomUUID mints a random (never hardware-derived) RFC-4122 v4 UUID —
// plan §D2: stronger than NIC hashing and rotation-capable.
func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is a system-level fault; fall back to a
		// time-derived value rather than panicking (library code never
		// panics). The server rejects a malformed UUID, the batch is
		// dropped, and the next cycle retries.
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])
}

// InstallID returns the install identity, minting a random one on first
// use (plan §D2). Rotating it orphans history server-side — the documented
// trade-off behind `observer telemetry reset-id`.
func (c *Collector) InstallID(ctx context.Context) (string, error) {
	iid, err := c.store.InstallID(ctx)
	if err != nil {
		return "", fmt.Errorf("telemetry.InstallID: %w", err)
	}
	if iid != "" {
		return iid, nil
	}
	// inst- + 12 hex chars (contract installRe).
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("telemetry.InstallID: mint: %w", err)
	}
	fresh := "inst-" + hex.EncodeToString(raw[:])
	// The store keeps a concurrent minter's id when one won; both readers
	// then agree on ONE identity.
	stored, err := c.store.ClaimInstallID(ctx, fresh)
	if err != nil {
		return "", fmt.Errorf("telemetry.InstallID: store: %w", err)
	}
	if stored == "" {
		return "", fmt.Errorf("telemetry.InstallID: mint failed")
	}
	return stored, nil
}

// ResetInstallID mints a fresh random identity (the plan's "reset id"
// button). Staged rows keep the OLD install_id and are purged — the new id
// must never mix with the old identity's rows. Server-side the old
// identity's history is orphaned (documented trade-off, plan §D2).
func (c *Collector) ResetInstallID(ctx context.Context) (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("telemetry.ResetInstallID: mint: %w", err)
	}
	fresh := "inst-" + hex.EncodeToString(raw[:])
	// The store purges the staged rows and, because the ack watermark
	// belongs to the old identity, restarts the seq at 1 and clears the
	// watermark: a kept last_ack_seq would hide every new row from
	// BuildEnvelope until the seq passed the old watermark.
	if err := c.store.ReplaceInstallID(ctx, fresh); err != nil {
		return "", fmt.Errorf("telemetry.ResetInstallID: %w", err)
	}
	return fresh, nil
}

// AdoptInstallID makes iid this node's install identity — the cloud telemetry
// lane derives it from the device key, so the server, not a local random draw,
// decides it. Staged rows are re-keyed to the new id (they are content-free
// and were never sent under the old one); the seq counter and ack watermark
// carry on. A no-op when iid already matches.
func (c *Collector) AdoptInstallID(ctx context.Context, iid string) error {
	// Read without minting: on the cloud lane a fresh local random id would
	// only be replaced here, so a NULL id is adopted directly.
	cur, err := c.store.InstallID(ctx)
	if err != nil {
		return fmt.Errorf("telemetry.AdoptInstallID: read: %w", err)
	}
	if cur == iid {
		return nil
	}
	if err := c.store.RekeyInstallID(ctx, cur, iid); err != nil {
		return fmt.Errorf("telemetry.AdoptInstallID: %w", err)
	}
	return nil
}

// stageBounds is the staging table's bounds at the collector's clock (plan
// §D2: hard row ceiling and age ceiling, drop-oldest, honest dropped
// counter). The store enforces them after every insert.
func (c *Collector) stageBounds() StageBounds {
	return StageBounds{
		MaxRows: MaxStagedEvents,
		Cutoff:  c.now().UTC().Add(-StagedMaxAge).Format(time.RFC3339),
	}
}

// DropThrough deletes the staged rows in (lastAck, through] for the
// collector's install id — the permanent-rejection path (plan §D3/A3:
// bad_schema / unknown_version batches are dropped, never retried).
// Dropped rows count into telemetry_state.dropped_count so the gap ships
// in batch_meta. Rows at or below lastAck are already acked (never
// re-sent); rows above `through` stay staged for the next cycle.
func (c *Collector) DropThrough(ctx context.Context, lastAck, through int64) (int64, error) {
	iid, err := c.InstallID(ctx)
	if err != nil {
		return 0, err
	}
	n, err := c.store.DropThrough(ctx, iid, lastAck, through)
	if err != nil {
		return n, fmt.Errorf("telemetry.DropThrough: %w", err)
	}
	return n, nil
}

// PurgeAboveTier removes staged rows the given tier may no longer emit —
// the tier-downgrade path (plan §D2: "staged deep events are purged on
// downgrade"). deep rows go unless the tier is deep; everything else stays
// for usage/error tiers that still admit it.
func (c *Collector) PurgeAboveTier(ctx context.Context, tier string) (int64, error) {
	purged, err := c.store.PurgeStaged(ctx, func(event string) bool {
		return !contract.TierAllows(tier, event)
	})
	if err != nil {
		return purged, fmt.Errorf("telemetry.PurgeAboveTier: %w", err)
	}
	return purged, nil
}
