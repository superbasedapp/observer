package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
)

// cloudrelayframes.go is the ONE writer of cloud_relay_frames and
// cloud_relay_state.seen_floor (agent migration 262; review round 1,
// findings 5 and 6): the node's bounded record of the sealed relay frames it
// handled, keyed by the frame id the sender MAC authenticates. The pull lane
// (internal/cloudrelaysvc) reads it through its Ledger seam.

// relayFrameTimeLayout is the fixed-width UTC seconds layout of sealed_at,
// so it sorts as text.
const relayFrameTimeLayout = "2006-01-02T15:04:05Z"

// CloudRelayFrameRecord is one frame id's record.
type CloudRelayFrameRecord struct {
	// Done: landed, dropped or refused earlier (a replay if seen again).
	Done bool
	// Attempts / FirstFailedAt: failed landings so far.
	Attempts      int
	FirstFailedAt time.Time
	// Floor: every frame sealed at or before it counts as stale.
	Floor time.Time
}

// CloudRelayFrameSeen returns the record of frameID under keyID (zero when
// unknown) and the record's floor.
func (s *Store) CloudRelayFrameSeen(ctx context.Context, keyID, frameID string) (CloudRelayFrameRecord, error) {
	var rec CloudRelayFrameRecord
	var floor string
	err := s.db.QueryRowContext(ctx, `SELECT seen_floor FROM cloud_relay_state WHERE id = 1`).Scan(&floor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return rec, fmt.Errorf("store.CloudRelayFrameSeen: %w", err)
	}
	rec.Floor = parseRelayFrameTime(floor)
	var state, firstFailed string
	err = s.db.QueryRowContext(ctx,
		`SELECT state, attempts, first_failed_at FROM cloud_relay_frames WHERE key_id = ? AND frame_id = ?`,
		keyID, frameID).Scan(&state, &rec.Attempts, &firstFailed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return rec, nil
	case err != nil:
		return rec, fmt.Errorf("store.CloudRelayFrameSeen: %w", err)
	}
	rec.Done = state == "done"
	rec.FirstFailedAt = parseRelayFrameTime(firstFailed)
	return rec, nil
}

// CloudRelayFrameDone records frameID as handled, then prunes the record:
// rows sealed before cloudrelay.MaxFrameAge go (such a frame is refused as
// stale anyway), and past cloudrelay.SeenFramesKept the oldest handled rows
// go and seen_floor rises to the newest sealing time removed.
func (s *Store) CloudRelayFrameDone(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) error {
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO cloud_relay_frames (key_id, frame_id, sealed_at, state, updated_at)
VALUES (?, ?, ?, 'done', ?)
ON CONFLICT (key_id, frame_id) DO UPDATE SET state = 'done', updated_at = excluded.updated_at`,
		keyID, frameID, sealedAt.UTC().Format(relayFrameTimeLayout), cloudFormatTime(now)); err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cloud_relay_frames WHERE sealed_at < ?`,
		now.Add(-cloudrelay.MaxFrameAge).UTC().Format(relayFrameTimeLayout)); err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: prune: %w", err)
	}
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_relay_frames WHERE state = 'done'`).Scan(&n); err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: count: %w", err)
	}
	if over := n - cloudrelay.SeenFramesKept; over > 0 {
		var edge string
		if err := tx.QueryRowContext(ctx, `
SELECT sealed_at FROM cloud_relay_frames WHERE state = 'done' ORDER BY sealed_at ASC LIMIT 1 OFFSET ?`, over-1).Scan(&edge); err != nil {
			return fmt.Errorf("store.CloudRelayFrameDone: trim edge: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cloud_relay_frames WHERE state = 'done' AND sealed_at <= ?`, edge); err != nil {
			return fmt.Errorf("store.CloudRelayFrameDone: trim: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE cloud_relay_state SET seen_floor = ?, updated_at = ? WHERE id = 1 AND seen_floor < ?`,
			edge, cloudFormatTime(now), edge); err != nil {
			return fmt.Errorf("store.CloudRelayFrameDone: floor: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.CloudRelayFrameDone: %w", err)
	}
	return nil
}

// CloudRelayFrameFailed records one failed landing of frameID and returns
// the record after it.
func (s *Store) CloudRelayFrameFailed(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) (CloudRelayFrameRecord, error) {
	at := cloudFormatTime(now)
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO cloud_relay_frames (key_id, frame_id, sealed_at, state, attempts, first_failed_at, updated_at)
VALUES (?, ?, ?, 'failing', 1, ?, ?)
ON CONFLICT (key_id, frame_id) DO UPDATE SET
  attempts = cloud_relay_frames.attempts + 1,
  first_failed_at = CASE WHEN cloud_relay_frames.first_failed_at = '' THEN excluded.first_failed_at ELSE cloud_relay_frames.first_failed_at END,
  updated_at = excluded.updated_at
WHERE cloud_relay_frames.state = 'failing'`,
		keyID, frameID, sealedAt.UTC().Format(relayFrameTimeLayout), at, at); err != nil {
		return CloudRelayFrameRecord{}, fmt.Errorf("store.CloudRelayFrameFailed: %w", err)
	}
	return s.CloudRelayFrameSeen(ctx, keyID, frameID)
}

// parseRelayFrameTime reads a stored time ("" is zero).
func parseRelayFrameTime(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC()
	}
	return time.Time{}
}
