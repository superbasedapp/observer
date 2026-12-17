//go:build !sbo_omit_telemetry

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/telemetry"
)

// telemetry.go is the ONE store seam of the usage telemetry collector
// (internal/telemetry, TEL-S9): the only writer of the NODE-LOCAL
// telemetry_staged / telemetry_state tables and of the durable dedup record
// telemetry_stage_keys / telemetry_derive_state (agent migration 271,
// TEL-S10), and the only SQL that reads the
// capture tables (sessions, actions, token_usage, failure_context,
// terminal_run_session) for a derive pass. None of it is selected by
// orgpush.go (tests/invariant/privacy_test.go); the staged rows leave only
// through the telemetry rail's own batch path.
//
// TelemetryStore implements telemetry.Store; the collector holds no SQL.

// TelemetryStore is the database side of the telemetry collector. Construct
// with NewTelemetryStore; the value satisfies telemetry.Store.
type TelemetryStore struct{ db *sql.DB }

// NewTelemetryStore builds the telemetry seam over the node's database
// handle.
func NewTelemetryStore(db *sql.DB) *TelemetryStore { return &TelemetryStore{db: db} }

var _ telemetry.Store = (*TelemetryStore)(nil)

// InstallID returns the stored install id, "" when none was minted.
func (t *TelemetryStore) InstallID(ctx context.Context) (string, error) {
	var iid sql.NullString
	if err := t.db.QueryRowContext(ctx,
		`SELECT install_id FROM telemetry_state WHERE id = 1`).Scan(&iid); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.InstallID: %w", err)
	}
	return iid.String, nil
}

// ClaimInstallID stores fresh as the install id when none is stored, then
// re-reads it: a concurrent minter may have won, and both callers then agree
// on one identity.
func (t *TelemetryStore) ClaimInstallID(ctx context.Context, fresh string) (string, error) {
	if _, err := t.db.ExecContext(ctx,
		`UPDATE telemetry_state SET install_id = ? WHERE id = 1 AND install_id IS NULL`, fresh); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.ClaimInstallID: %w", err)
	}
	var stored sql.NullString
	if err := t.db.QueryRowContext(ctx,
		`SELECT install_id FROM telemetry_state WHERE id = 1`).Scan(&stored); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.ClaimInstallID: reread: %w", err)
	}
	return stored.String, nil
}

// ReplaceInstallID makes iid the install identity and discards the old
// identity's state in one transaction: every staged row is purged, the seq
// counter restarts at 1 and the ack watermark is cleared (a kept watermark
// would hide the new identity's rows until its seq passed the old one).
// Before the purge, the dedup records of the rows that were never acked (and
// have no acked copy) are forgotten, so the next pass derives them again
// under iid; the records of acked rows stay (TEL-S10: never sent twice).
// The turn key is cleared, so the next pass mints a new one and the new
// identity's turn ids cannot be joined to the old one's (v1.49.2 review S5).
func (t *TelemetryStore) ReplaceInstallID(ctx context.Context, iid string) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM telemetry_stage_keys
		WHERE EXISTS (
			SELECT 1 FROM telemetry_staged s
			WHERE s.event = telemetry_stage_keys.event AND s.dedup_key = telemetry_stage_keys.dedup_key
			  AND s.seq > (SELECT last_ack_seq FROM telemetry_state WHERE id = 1))
		AND NOT EXISTS (
			SELECT 1 FROM telemetry_staged a
			WHERE a.event = telemetry_stage_keys.event AND a.dedup_key = telemetry_stage_keys.dedup_key
			  AND a.seq <= (SELECT last_ack_seq FROM telemetry_state WHERE id = 1))`); err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: forget unsent keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM telemetry_staged`); err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: purge staged: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE telemetry_state SET install_id = ?, next_seq = 1, last_ack_seq = 0 WHERE id = 1`, iid); err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE telemetry_derive_state SET turn_key = '' WHERE id = 1`); err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: turn key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.TelemetryStore.ReplaceInstallID: commit: %w", err)
	}
	return nil
}

// RekeyInstallID makes to the install identity and re-keys the staged rows
// held under from, in one transaction; the seq counter and ack watermark
// carry on.
func (t *TelemetryStore) RekeyInstallID(ctx context.Context, from, to string) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.TelemetryStore.RekeyInstallID: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE telemetry_staged SET install_id = ? WHERE install_id = ?`, to, from); err != nil {
		return fmt.Errorf("store.TelemetryStore.RekeyInstallID: re-key staged: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE telemetry_state SET install_id = ? WHERE id = 1`, to); err != nil {
		return fmt.Errorf("store.TelemetryStore.RekeyInstallID: state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.TelemetryStore.RekeyInstallID: commit: %w", err)
	}
	return nil
}

// StagedCount reports how many rows the staging table holds.
func (t *TelemetryStore) StagedCount(ctx context.Context) (int, error) {
	var n int
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_staged`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.StagedCount: %w", err)
	}
	return n, nil
}

// StagedAfter returns the staged rows of install iid with a seq above after,
// in seq order.
func (t *TelemetryStore) StagedAfter(ctx context.Context, iid string, after int64) ([]telemetry.StagedRow, error) {
	rows, err := t.db.QueryContext(ctx, `
		SELECT seq, event, payload, created_at
		FROM telemetry_staged
		WHERE install_id = ? AND seq > ?
		ORDER BY seq`, iid, after)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.StagedAfter: %w", err)
	}
	defer rows.Close()
	var out []telemetry.StagedRow
	for rows.Next() {
		var r telemetry.StagedRow
		if err := rows.Scan(&r.Seq, &r.Event, &r.Payload, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.StagedAfter: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.StagedAfter: rows: %w", err)
	}
	return out, nil
}

// DropStaged deletes one staged row and, when that succeeded, counts it into
// dropped_count.
func (t *TelemetryStore) DropStaged(ctx context.Context, seq int64) error {
	if _, err := t.db.ExecContext(ctx, `DELETE FROM telemetry_staged WHERE seq = ?`, seq); err != nil {
		return fmt.Errorf("store.TelemetryStore.DropStaged: %w", err)
	}
	if _, err := t.db.ExecContext(ctx,
		`UPDATE telemetry_state SET dropped_count = dropped_count + 1 WHERE id = 1`); err != nil {
		return fmt.Errorf("store.TelemetryStore.DropStaged: count: %w", err)
	}
	return nil
}

// DropThrough deletes the staged rows of install iid with a seq in
// (lastAck, through] and counts them into dropped_count. It returns how many
// rows it deleted, also when the count update fails.
func (t *TelemetryStore) DropThrough(ctx context.Context, iid string, lastAck, through int64) (int64, error) {
	res, err := t.db.ExecContext(ctx,
		`DELETE FROM telemetry_staged
		 WHERE install_id = ? AND seq > ? AND seq <= ?`, iid, lastAck, through)
	if err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.DropThrough: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if _, err := t.db.ExecContext(ctx,
			`UPDATE telemetry_state SET dropped_count = dropped_count + ? WHERE id = 1`, n); err != nil {
			return n, fmt.Errorf("store.TelemetryStore.DropThrough: count: %w", err)
		}
	}
	return n, nil
}

// PurgeStaged deletes every staged row whose event drop reports true and
// returns how many it deleted.
func (t *TelemetryStore) PurgeStaged(ctx context.Context, drop func(event string) bool) (int64, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT seq, event FROM telemetry_staged`)
	if err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.PurgeStaged: list: %w", err)
	}
	defer rows.Close()
	var doomed []int64
	for rows.Next() {
		var seq int64
		var event string
		if err := rows.Scan(&seq, &event); err != nil {
			return 0, fmt.Errorf("store.TelemetryStore.PurgeStaged: scan: %w", err)
		}
		if drop(event) {
			doomed = append(doomed, seq)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.PurgeStaged: rows: %w", err)
	}
	_ = rows.Close()
	var purged int64
	for _, seq := range doomed {
		res, err := t.db.ExecContext(ctx, `DELETE FROM telemetry_staged WHERE seq = ?`, seq)
		if err != nil {
			return purged, fmt.Errorf("store.TelemetryStore.PurgeStaged: delete: %w", err)
		}
		n, _ := res.RowsAffected()
		purged += n
	}
	return purged, nil
}

// LastAckSeq returns the durable send watermark.
func (t *TelemetryStore) LastAckSeq(ctx context.Context) (int64, error) {
	var acked int64
	if err := t.db.QueryRowContext(ctx,
		`SELECT COALESCE(last_ack_seq, 0) FROM telemetry_state WHERE id = 1`).Scan(&acked); err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.LastAckSeq: %w", err)
	}
	return acked, nil
}

// Ack raises the send watermark to lastSeq (never lowers it) and records at
// as the last batch time.
func (t *TelemetryStore) Ack(ctx context.Context, lastSeq int64, at string) error {
	if _, err := t.db.ExecContext(ctx,
		`UPDATE telemetry_state SET last_ack_seq = MAX(last_ack_seq, ?), last_batch_at = ? WHERE id = 1`,
		lastSeq, at); err != nil {
		return fmt.Errorf("store.TelemetryStore.Ack: %w", err)
	}
	return nil
}

// Derive runs fn in one transaction and commits when fn returns nil.
func (t *TelemetryStore) Derive(ctx context.Context, fn func(telemetry.DeriveTx) error) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.TelemetryStore.Derive: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(&telemetryDeriveTx{tx: tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.TelemetryStore.Derive: commit: %w", err)
	}
	return nil
}

// telemetryDeriveTx is one derive pass's transaction (telemetry.DeriveTx).
type telemetryDeriveTx struct{ tx *sql.Tx }

// StagedKeys returns the (event, dedup key, created at) of the staged rows
// created at or after since.
func (d *telemetryDeriveTx) StagedKeys(ctx context.Context, since string) ([]telemetry.StagedKey, error) {
	return scanTelemetryKeys(ctx, d.tx, "store.TelemetryStore.StagedKeys",
		`SELECT event, dedup_key, created_at FROM telemetry_staged WHERE created_at >= ?`, since)
}

// StageKeys returns every durable identity record.
func (d *telemetryDeriveTx) StageKeys(ctx context.Context) ([]telemetry.StagedKey, error) {
	return scanTelemetryKeys(ctx, d.tx, "store.TelemetryStore.StageKeys",
		`SELECT event, dedup_key, staged_at FROM telemetry_stage_keys`)
}

// scanTelemetryKeys runs a three-column (event, key, time) query.
func scanTelemetryKeys(ctx context.Context, tx *sql.Tx, op, q string, args ...any) ([]telemetry.StagedKey, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	defer rows.Close()
	var out []telemetry.StagedKey
	for rows.Next() {
		var k telemetry.StagedKey
		if err := rows.Scan(&k.Event, &k.DedupKey, &k.CreatedAt); err != nil {
			return nil, fmt.Errorf("%s: scan: %w", op, err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: rows: %w", op, err)
	}
	return out, nil
}

// PruneStageKeys deletes the identity records staged before before.
func (d *telemetryDeriveTx) PruneStageKeys(ctx context.Context, before string) error {
	if _, err := d.tx.ExecContext(ctx, `DELETE FROM telemetry_stage_keys WHERE staged_at < ?`, before); err != nil {
		return fmt.Errorf("store.TelemetryStore.PruneStageKeys: %w", err)
	}
	return nil
}

// TurnKey returns the install's turn key, storing fresh first when none is
// stored. The state row is UpgradeDedup's, which runs earlier in the pass.
func (d *telemetryDeriveTx) TurnKey(ctx context.Context, fresh string) (string, error) {
	if _, err := d.tx.ExecContext(ctx,
		`UPDATE telemetry_derive_state SET turn_key = ? WHERE id = 1 AND turn_key = ''`, fresh); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.TurnKey: %w", err)
	}
	var key string
	if err := d.tx.QueryRowContext(ctx, `SELECT turn_key FROM telemetry_derive_state WHERE id = 1`).Scan(&key); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.TurnKey: read: %w", err)
	}
	return key, nil
}

// UpgradeDedup moves the store onto the durable dedup record once: on the
// first call (no telemetry_derive_state row yet) the staged rows' identities,
// except the windowed events', become records, and the counter floor is the
// newest staged row of a counter event. It returns the stored floor.
func (d *telemetryDeriveTx) UpgradeDedup(ctx context.Context, counters, windowed []string) (string, error) {
	var floor string
	err := d.tx.QueryRowContext(ctx, `SELECT counters_from FROM telemetry_derive_state WHERE id = 1`).Scan(&floor)
	if err == nil {
		return floor, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store.TelemetryStore.UpgradeDedup: state: %w", err)
	}
	staged, err := d.stagedIdentities(ctx)
	if err != nil {
		return "", err
	}
	isWindowed := setOf(windowed)
	isCounter := setOf(counters)
	for _, k := range staged {
		if isCounter[k.Event] && k.CreatedAt > floor {
			floor = k.CreatedAt
		}
		if isWindowed[k.Event] {
			continue
		}
		if _, err := d.tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO telemetry_stage_keys (event, dedup_key, staged_at) VALUES (?, ?, ?)`,
			k.Event, k.DedupKey, k.CreatedAt); err != nil {
			return "", fmt.Errorf("store.TelemetryStore.UpgradeDedup: record staged key: %w", err)
		}
	}
	if _, err := d.tx.ExecContext(ctx,
		`INSERT INTO telemetry_derive_state (id, counters_from) VALUES (1, ?)`, floor); err != nil {
		return "", fmt.Errorf("store.TelemetryStore.UpgradeDedup: write state: %w", err)
	}
	return floor, nil
}

// stagedIdentities is every keyed staged row's (event, dedup_key) with the
// newest created_at among its copies.
func (d *telemetryDeriveTx) stagedIdentities(ctx context.Context) ([]telemetry.StagedKey, error) {
	return scanTelemetryKeys(ctx, d.tx, "store.TelemetryStore.UpgradeDedup: staged keys",
		`SELECT event, dedup_key, MAX(created_at) FROM telemetry_staged
		 WHERE dedup_key != '' GROUP BY event, dedup_key`)
}

// setOf is a membership set of names.
func setOf(names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}

// InAppSessions returns the ids of sessions correlated to a dashboard
// terminal run at or above minConfidence.
func (d *telemetryDeriveTx) InAppSessions(ctx context.Context, minConfidence float64) ([]string, error) {
	rows, err := d.tx.QueryContext(ctx,
		`SELECT DISTINCT session_id FROM terminal_run_session WHERE confidence >= ?`,
		minConfidence)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.InAppSessions: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.InAppSessions: scan: %w", err)
		}
		out = append(out, sid)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.InAppSessions: rows: %w", err)
	}
	return out, nil
}

// Sessions returns the sessions that started or ended at or after since,
// oldest start first.
func (d *telemetryDeriveTx) Sessions(ctx context.Context, since string) ([]telemetry.SessionRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT s.id, COALESCE(s.tool, ''), COALESCE(s.started_at, ''),
		       COALESCE(s.ended_at, ''), COALESCE(s.error_rate, 0)
		FROM sessions s
		WHERE COALESCE(s.started_at, '') >= ? OR COALESCE(s.ended_at, '') >= ?
		ORDER BY s.started_at`, since, since)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.Sessions: %w", err)
	}
	defer rows.Close()
	var out []telemetry.SessionRow
	for rows.Next() {
		var s telemetry.SessionRow
		if err := rows.Scan(&s.ID, &s.Tool, &s.StartedAt, &s.EndedAt, &s.ErrorRate); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.Sessions: scan: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.Sessions: rows: %w", err)
	}
	return out, nil
}

// ActionCounts returns the action counts per (session, action type, hour)
// of the actions timestamped in [from, through). The hour is the stored
// timestamp's first 13 characters, the same text order the range compares.
func (d *telemetryDeriveTx) ActionCounts(ctx context.Context, from, through string) ([]telemetry.ActionCountRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT COALESCE(session_id, ''), COALESCE(action_type, ''), substr(timestamp, 1, 13), COUNT(*)
		FROM actions
		WHERE timestamp >= ? AND timestamp < ?
		GROUP BY session_id, action_type, substr(timestamp, 1, 13)
		ORDER BY 3, 1, 2`, from, through)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.ActionCounts: %w", err)
	}
	defer rows.Close()
	var out []telemetry.ActionCountRow
	for rows.Next() {
		var r telemetry.ActionCountRow
		if err := rows.Scan(&r.SessionID, &r.ActionType, &r.Hour, &r.Count); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.ActionCounts: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.ActionCounts: rows: %w", err)
	}
	return out, nil
}

// TokenTotals returns the token sums per (session, model, hour) of the token
// rows timestamped in [from, through). model is nullable in token_usage: a
// NULL reads as "" (it failed the scan, and so the whole pass, until
// TEL-S10).
func (d *telemetryDeriveTx) TokenTotals(ctx context.Context, from, through string) ([]telemetry.TokenTotalRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT session_id, COALESCE(model, ''), substr(timestamp, 1, 13),
		       SUM(COALESCE(input_tokens, 0)), SUM(COALESCE(output_tokens, 0)),
		       SUM(COALESCE(cache_read_tokens, 0))
		FROM token_usage
		WHERE timestamp >= ? AND timestamp < ?
		GROUP BY session_id, model, substr(timestamp, 1, 13)
		ORDER BY 3, 1, 2`, from, through)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.TokenTotals: %w", err)
	}
	defer rows.Close()
	var out []telemetry.TokenTotalRow
	for rows.Next() {
		var r telemetry.TokenTotalRow
		if err := rows.Scan(&r.SessionID, &r.Model, &r.Hour, &r.Input, &r.Output, &r.CacheRead); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.TokenTotals: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.TokenTotals: rows: %w", err)
	}
	return out, nil
}

// FailureCounts returns the failure counts per (session, error category,
// hour) of the failures timestamped in [from, through).
func (d *telemetryDeriveTx) FailureCounts(ctx context.Context, from, through string) ([]telemetry.FailureCountRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT session_id, COALESCE(error_category, ''), substr(timestamp, 1, 13), COUNT(*)
		FROM failure_context
		WHERE timestamp >= ? AND timestamp < ?
		GROUP BY session_id, error_category, substr(timestamp, 1, 13)
		ORDER BY 3, 1, 2`, from, through)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.FailureCounts: %w", err)
	}
	defer rows.Close()
	var out []telemetry.FailureCountRow
	for rows.Next() {
		var r telemetry.FailureCountRow
		if err := rows.Scan(&r.SessionID, &r.Category, &r.Hour, &r.Count); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.FailureCounts: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.FailureCounts: rows: %w", err)
	}
	return out, nil
}

// Prompts returns the user_prompt actions from since on, ordered by session
// then id. Text is the stored prompt (raw input, else target): the collector
// reads it only to classify the prompt locally.
func (d *telemetryDeriveTx) Prompts(ctx context.Context, since string) ([]telemetry.PromptRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT id, COALESCE(session_id, ''), timestamp,
		       COALESCE(NULLIF(raw_tool_input, ''), target, '')
		FROM actions
		WHERE action_type = 'user_prompt' AND timestamp >= ?
		ORDER BY session_id, id`, since)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.Prompts: %w", err)
	}
	defer rows.Close()
	var out []telemetry.PromptRow
	for rows.Next() {
		var r telemetry.PromptRow
		if err := rows.Scan(&r.ID, &r.SessionID, &r.Timestamp, &r.Text); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.Prompts: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.Prompts: rows: %w", err)
	}
	return out, nil
}

// SessionTokens returns session sid's token rows from since on.
func (d *telemetryDeriveTx) SessionTokens(ctx context.Context, sid, since string) ([]telemetry.TokenRow, error) {
	rows, err := d.tx.QueryContext(ctx, `
		SELECT timestamp, COALESCE(model, ''), COALESCE(input_tokens, 0), COALESCE(output_tokens, 0),
		       COALESCE(cache_read_tokens, 0), COALESCE(cache_creation_tokens, 0)
		FROM token_usage WHERE session_id = ? AND timestamp >= ?`, sid, since)
	if err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.SessionTokens: %w", err)
	}
	defer rows.Close()
	var out []telemetry.TokenRow
	for rows.Next() {
		var r telemetry.TokenRow
		if err := rows.Scan(&r.Timestamp, &r.Model, &r.Input, &r.Output, &r.CacheRead, &r.CacheCreation); err != nil {
			return nil, fmt.Errorf("store.TelemetryStore.SessionTokens: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.TelemetryStore.SessionTokens: rows: %w", err)
	}
	return out, nil
}

// SessionLastActivity returns the newest action timestamp and the newest
// token timestamp of session sid from since on ("" when none).
func (d *telemetryDeriveTx) SessionLastActivity(ctx context.Context, sid, since string) (string, string, error) {
	var a, b string
	if err := d.tx.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT MAX(timestamp) FROM actions WHERE session_id = ? AND timestamp >= ?), ''),
		       COALESCE((SELECT MAX(timestamp) FROM token_usage WHERE session_id = ? AND timestamp >= ?), '')`,
		sid, since, sid, since).Scan(&a, &b); err != nil {
		return "", "", fmt.Errorf("store.TelemetryStore.SessionLastActivity: %w", err)
	}
	return a, b, nil
}

// DroppedCount returns the cumulative count of dropped staged events.
func (d *telemetryDeriveTx) DroppedCount(ctx context.Context) (int64, error) {
	var dropped int64
	if err := d.tx.QueryRowContext(ctx,
		`SELECT dropped_count FROM telemetry_state WHERE id = 1`).Scan(&dropped); err != nil {
		return 0, fmt.Errorf("store.TelemetryStore.DroppedCount: %w", err)
	}
	return dropped, nil
}

// Stage assigns the next seq under the stored install id, writes ev with its
// dedup key in its own column (local identity, never in the payload), records
// the identity durably when ev.Remember, then enforces the bounds.
func (d *telemetryDeriveTx) Stage(ctx context.Context, ev telemetry.StagedEvent, bounds telemetry.StageBounds) error {
	var iid string
	if err := d.tx.QueryRowContext(ctx,
		`SELECT COALESCE(install_id, '') FROM telemetry_state WHERE id = 1`).Scan(&iid); err != nil {
		return fmt.Errorf("store.TelemetryStore.Stage: state: %w", err)
	}
	if iid == "" {
		return fmt.Errorf("store.TelemetryStore.Stage: no install identity (Derive mints it first)")
	}
	var nextSeq int64
	if err := d.tx.QueryRowContext(ctx,
		`UPDATE telemetry_state SET next_seq = next_seq + 1 WHERE id = 1 RETURNING next_seq - 1`).Scan(&nextSeq); err != nil {
		return fmt.Errorf("store.TelemetryStore.Stage: seq: %w", err)
	}
	if _, err := d.tx.ExecContext(ctx,
		`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		iid, nextSeq, ev.Event, ev.Payload, len(ev.Payload), ev.CreatedAt, ev.DedupKey); err != nil {
		return fmt.Errorf("store.TelemetryStore.Stage: insert: %w", err)
	}
	if ev.Remember && ev.DedupKey != "" {
		if _, err := d.tx.ExecContext(ctx,
			`INSERT INTO telemetry_stage_keys (event, dedup_key, staged_at) VALUES (?, ?, ?)
			 ON CONFLICT(event, dedup_key) DO UPDATE SET staged_at = excluded.staged_at`,
			ev.Event, ev.DedupKey, ev.CreatedAt); err != nil {
			return fmt.Errorf("store.TelemetryStore.Stage: record key: %w", err)
		}
	}
	return enforceTelemetryBounds(ctx, d.tx, bounds)
}

// enforceTelemetryBounds keeps the staging table bounded: the row ceiling
// and the age ceiling, drop-oldest (plan §D2). Only an evicted row the server
// has not acknowledged is counted into dropped_count: an acknowledged row
// stays staged for deduplication only, and evicting it loses nothing, so
// counting it would report a gap that is not there. Runs inside the
// caller's transaction.
func enforceTelemetryBounds(ctx context.Context, tx *sql.Tx, bounds telemetry.StageBounds) error {
	if err := evictTelemetryStaged(ctx, tx, countStagedOverCeiling, deleteStagedOverCeiling, bounds.MaxRows); err != nil {
		return fmt.Errorf("store.enforceTelemetryBounds: row ceiling: %w", err)
	}
	if err := evictTelemetryStaged(ctx, tx, countStagedAged, deleteStagedAged, bounds.Cutoff); err != nil {
		return fmt.Errorf("store.enforceTelemetryBounds: age ceiling: %w", err)
	}
	return nil
}

// The two bounds, each as the count of the unacknowledged rows it would
// evict and the eviction itself (one bound argument each).
const (
	countStagedOverCeiling = `SELECT COUNT(*) FROM telemetry_staged
		WHERE id IN (SELECT id FROM telemetry_staged ORDER BY id DESC LIMIT -1 OFFSET ?)
		  AND seq > COALESCE((SELECT last_ack_seq FROM telemetry_state WHERE id = 1), 0)`
	deleteStagedOverCeiling = `DELETE FROM telemetry_staged
		WHERE id IN (SELECT id FROM telemetry_staged ORDER BY id DESC LIMIT -1 OFFSET ?)`
	countStagedAged = `SELECT COUNT(*) FROM telemetry_staged
		WHERE created_at < ?
		  AND seq > COALESCE((SELECT last_ack_seq FROM telemetry_state WHERE id = 1), 0)`
	deleteStagedAged = `DELETE FROM telemetry_staged WHERE created_at < ?`
)

// evictTelemetryStaged runs one bound: it counts the unacknowledged rows
// the bound evicts, evicts them all, and adds the count to dropped_count.
func evictTelemetryStaged(ctx context.Context, tx *sql.Tx, countQuery, deleteQuery string, arg any) error {
	var unacked int64
	if err := tx.QueryRowContext(ctx, countQuery, arg).Scan(&unacked); err != nil {
		return fmt.Errorf("count: %w", err)
	}
	if _, err := tx.ExecContext(ctx, deleteQuery, arg); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	if unacked > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE telemetry_state SET dropped_count = dropped_count + ? WHERE id = 1`, unacked); err != nil {
			return fmt.Errorf("count dropped: %w", err)
		}
	}
	return nil
}
