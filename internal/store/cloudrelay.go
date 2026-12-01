package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// cloudrelay.go is the ONE writer of cloud_relay_state and cloud_relay_events
// (agent migration 262, lane CCP-C, hardened by lane CCP-INT): the node's
// sealed-relay consent record, its relay public key, the pending revoke, the
// relay's own landing cap, the pull lane's content-free counters and the
// audit record of refused and dropped frames. Node-local; orgpush.go never
// names the tables (the privacy sentinel lists them).

// CloudRelayState is the node's relay record.
type CloudRelayState struct {
	Consent      cloudrelay.Consent
	KeyID        string
	PublicKey    string
	RegisteredAt time.Time
	// PendingRevokeAt is set while a disable could not reach the relay.
	PendingRevokeAt time.Time
	// RegisteredElsewhereAt is set when the relay's active inbox is another
	// key (finding D1).
	RegisteredElsewhereAt time.Time
	LandedDay             string
	LandedDayRows         int64
	LastPullAt            time.Time
	LastFrames            int64
	LastRows              int64
	LastRejected          int64
	LastDropped           int64
	LastError             string
	TotalFrames           int64
	TotalRows             int64
	TotalRejected         int64
	TotalRejectedMAC      int64
	TotalDropped          int64
}

// GetCloudRelayState reads the record; the zero value when there is none (the
// relay was never turned on).
func (s *Store) GetCloudRelayState(ctx context.Context) (CloudRelayState, error) {
	if s == nil {
		return CloudRelayState{}, errors.New("store.GetCloudRelayState: no store")
	}
	var (
		st                                                        CloudRelayState
		accepted, revoked, registered, pending, elsewhere, pulled string
	)
	err := s.db.QueryRowContext(ctx, `
SELECT consent_version, consent_accepted_at, consent_revoked_at, key_id, public_key, registered_at,
       pending_revoke_at, registered_elsewhere_at, landed_day, landed_day_rows,
       last_pull_at, last_pull_frames, last_landed_rows, last_rejected_frames, last_dropped_frames, last_error,
       total_frames, total_rows, total_rejected, total_rejected_mac, total_dropped
  FROM cloud_relay_state WHERE id = 1`).Scan(
		&st.Consent.Version, &accepted, &revoked, &st.KeyID, &st.PublicKey, &registered,
		&pending, &elsewhere, &st.LandedDay, &st.LandedDayRows,
		&pulled, &st.LastFrames, &st.LastRows, &st.LastRejected, &st.LastDropped, &st.LastError,
		&st.TotalFrames, &st.TotalRows, &st.TotalRejected, &st.TotalRejectedMAC, &st.TotalDropped)
	if errors.Is(err, sql.ErrNoRows) {
		return CloudRelayState{}, nil
	}
	if err != nil {
		return CloudRelayState{}, fmt.Errorf("store.GetCloudRelayState: %w", err)
	}
	st.Consent.AcceptedAt = cloudParseTime(accepted)
	st.Consent.RevokedAt = cloudParseTime(revoked)
	st.RegisteredAt = cloudParseTime(registered)
	st.PendingRevokeAt = cloudParseTime(pending)
	st.RegisteredElsewhereAt = cloudParseTime(elsewhere)
	st.LastPullAt = cloudParseTime(pulled)
	return st, nil
}

// CloudRelayConsent is cloudgateway.RelayConsentSource: the consent record
// the gateway's relay gate checks.
func (s *Store) CloudRelayConsent(ctx context.Context) (cloudrelay.Consent, error) {
	st, err := s.GetCloudRelayState(ctx)
	return st.Consent, err
}

// ensureCloudRelayRow creates the singleton row when it is missing.
func (s *Store) ensureCloudRelayRow(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cloud_relay_state (id, updated_at) VALUES (1, ?) ON CONFLICT(id) DO NOTHING`, cloudFormatTime(now))
	return err
}

// AcceptCloudRelayConsent records the owner's acceptance of the relay
// consent text version. Only the current text may be accepted.
func (s *Store) AcceptCloudRelayConsent(ctx context.Context, version string, now time.Time) error {
	if version != cloudrelay.ConsentVersion {
		return fmt.Errorf("store.AcceptCloudRelayConsent: consent version %q is not the current text %q", version, cloudrelay.ConsentVersion)
	}
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.AcceptCloudRelayConsent: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE cloud_relay_state SET consent_version = ?, consent_accepted_at = ?, consent_revoked_at = '', updated_at = ?
 WHERE id = 1`, version, cloudFormatTime(now), cloudFormatTime(now))
	if err != nil {
		return fmt.Errorf("store.AcceptCloudRelayConsent: %w", err)
	}
	return nil
}

// SetCloudRelayRegistered records the key the relay accepted. A new
// registration replaces the relay's inbox, so it also clears a pending revoke
// and a "registered elsewhere" mark.
func (s *Store) SetCloudRelayRegistered(ctx context.Context, keyID, publicKey string, now time.Time) error {
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.SetCloudRelayRegistered: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE cloud_relay_state SET key_id = ?, public_key = ?, registered_at = ?, pending_revoke_at = '',
       registered_elsewhere_at = '', updated_at = ? WHERE id = 1`,
		keyID, publicKey, cloudFormatTime(now), cloudFormatTime(now))
	if err != nil {
		return fmt.Errorf("store.SetCloudRelayRegistered: %w", err)
	}
	return nil
}

// RevokeCloudRelay turns the relay off on the node: the consent is revoked
// and the key record cleared (the caller deletes the private key and the
// sender MAC secret). pending records that the relay could not be reached to
// revoke the inbox, so the daemon retries; the counters are kept.
func (s *Store) RevokeCloudRelay(ctx context.Context, now time.Time, pending bool) error {
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.RevokeCloudRelay: %w", err)
	}
	p := ""
	if pending {
		p = cloudFormatTime(now)
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE cloud_relay_state SET consent_revoked_at = ?, key_id = '', public_key = '', registered_at = '',
       pending_revoke_at = ?, registered_elsewhere_at = '', updated_at = ?
 WHERE id = 1`, cloudFormatTime(now), p, cloudFormatTime(now))
	if err != nil {
		return fmt.Errorf("store.RevokeCloudRelay: %w", err)
	}
	return nil
}

// ClearCloudRelayPendingRevoke records that a retried revoke reached the
// relay.
func (s *Store) ClearCloudRelayPendingRevoke(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE cloud_relay_state SET pending_revoke_at = '', updated_at = ? WHERE id = 1`, cloudFormatTime(now))
	if err != nil {
		return fmt.Errorf("store.ClearCloudRelayPendingRevoke: %w", err)
	}
	return nil
}

// MarkCloudRelayRegisteredElsewhere records that the relay's active inbox is
// another key: the pull lane stops until this computer registers again.
func (s *Store) MarkCloudRelayRegisteredElsewhere(ctx context.Context, now time.Time) error {
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.MarkCloudRelayRegisteredElsewhere: %w", err)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE cloud_relay_state SET registered_elsewhere_at = ?, updated_at = ? WHERE id = 1`,
		cloudFormatTime(now), cloudFormatTime(now))
	if err != nil {
		return fmt.Errorf("store.MarkCloudRelayRegisteredElsewhere: %w", err)
	}
	return nil
}

// CloudRelayEvent is one refused or dropped frame (content-free).
type CloudRelayEvent struct {
	At      time.Time
	KeyID   string
	FrameID string
	Reason  string
}

// cloudRelayEventsKept bounds the audit record.
const cloudRelayEventsKept = 1000

// CloudRelayPullOutcome is one pull's content-free outcome.
type CloudRelayPullOutcome struct {
	Frames      int64
	Rows        int64
	Rejected    int64
	RejectedMAC int64
	Dropped     int64
	// ErrorClass is a short fixed token ("" on success), never raw output.
	ErrorClass string
	// KeyID is the relay key the pull ran under (for the events).
	KeyID string
	// Events are the refused and dropped frames.
	Events []CloudRelayEvent
}

// RecordCloudRelayPull records a pull's outcome and its audit events.
func (s *Store) RecordCloudRelayPull(ctx context.Context, o CloudRelayPullOutcome, now time.Time) error {
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return fmt.Errorf("store.RecordCloudRelayPull: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.RecordCloudRelayPull: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
UPDATE cloud_relay_state
   SET last_pull_at = ?, last_pull_frames = ?, last_landed_rows = ?, last_rejected_frames = ?, last_dropped_frames = ?,
       last_error = ?, total_frames = total_frames + ?, total_rows = total_rows + ?, total_rejected = total_rejected + ?,
       total_rejected_mac = total_rejected_mac + ?, total_dropped = total_dropped + ?, updated_at = ?
 WHERE id = 1`,
		cloudFormatTime(now), o.Frames, o.Rows, o.Rejected, o.Dropped, o.ErrorClass,
		o.Frames, o.Rows, o.Rejected, o.RejectedMAC, o.Dropped, cloudFormatTime(now)); err != nil {
		return fmt.Errorf("store.RecordCloudRelayPull: %w", err)
	}
	for _, e := range o.Events {
		at := e.At
		if at.IsZero() {
			at = now
		}
		key := e.KeyID
		if key == "" {
			key = o.KeyID
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO cloud_relay_events (at, key_id, frame_id, reason) VALUES (?, ?, ?, ?)`,
			cloudFormatTime(at), key, e.FrameID, e.Reason); err != nil {
			return fmt.Errorf("store.RecordCloudRelayPull: event: %w", err)
		}
	}
	if len(o.Events) > 0 {
		if _, err := tx.ExecContext(ctx, `
DELETE FROM cloud_relay_events WHERE id NOT IN (SELECT id FROM cloud_relay_events ORDER BY id DESC LIMIT ?)`,
			cloudRelayEventsKept); err != nil {
			return fmt.Errorf("store.RecordCloudRelayPull: trim events: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.RecordCloudRelayPull: %w", err)
	}
	return nil
}

// CloudRelayEvents returns the newest audit events, newest first.
func (s *Store) CloudRelayEvents(ctx context.Context, limit int) ([]CloudRelayEvent, error) {
	if limit <= 0 || limit > cloudRelayEventsKept {
		limit = cloudRelayEventsKept
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT at, key_id, frame_id, reason FROM cloud_relay_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store.CloudRelayEvents: %w", err)
	}
	defer rows.Close()
	var out []CloudRelayEvent
	for rows.Next() {
		var e CloudRelayEvent
		var at string
		if err := rows.Scan(&at, &e.KeyID, &e.FrameID, &e.Reason); err != nil {
			return nil, fmt.Errorf("store.CloudRelayEvents: %w", err)
		}
		e.At = cloudParseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// RelayLandingCapError refuses a relay batch that would take the relay key
// past its daily landing cap (cloudrelay.LandingRowsPerDay). Nothing landed.
type RelayLandingCapError struct {
	Batch int64
	Used  int64
	Cap   int64
}

func (e RelayLandingCapError) Error() string {
	return fmt.Sprintf("the relay batch's %d rows would take today's relay landings past their cap of %d rows (%d used)", e.Batch, e.Cap, e.Used)
}

// LandRelayEnvelope lands an ADMITTED relay batch through the same seam as
// LandCloudSessionEnvelope (ownership filter, PlanNode, Ingest, execution
// stamps, the reported-via tag under tokenID), but with the relay's own cap
// in place of the ship-token lifetime volume cap (lane CCP-INT finding D2):
// the rows the relay landed on the current UTC day plus this batch's rows must
// fit dayCap, else RelayLandingCapError and nothing lands. The day's count
// advances by what was inserted.
func (s *Store) LandRelayEnvelope(ctx context.Context, env orgcontract.PushEnvelope, tokenID string, dayCap int64, now time.Time) (CloudSessionLandResult, error) {
	cloudSessionLandMu.Lock()
	defer cloudSessionLandMu.Unlock()
	if err := s.ensureCloudRelayRow(ctx, now); err != nil {
		return CloudSessionLandResult{}, fmt.Errorf("store.LandRelayEnvelope: %w", err)
	}
	day := now.UTC().Format("2006-01-02")
	var (
		landedDay string
		used      int64
	)
	if err := s.db.QueryRowContext(ctx,
		`SELECT landed_day, landed_day_rows FROM cloud_relay_state WHERE id = 1`).Scan(&landedDay, &used); err != nil {
		return CloudSessionLandResult{}, fmt.Errorf("store.LandRelayEnvelope: %w", err)
	}
	if landedDay != day {
		used = 0
	}
	batch := int64(len(env.Actions) + len(env.TokenUsage))
	if used+batch > dayCap {
		return CloudSessionLandResult{}, RelayLandingCapError{Batch: batch, Used: used, Cap: dayCap}
	}
	res, err := s.landCloudSessionEnvelopeLocked(ctx, env, tokenID, false)
	if err != nil {
		return res, err
	}
	landed := int64(res.Ingest.ActionsInserted + res.Ingest.TokensInserted)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE cloud_relay_state SET landed_day = ?, landed_day_rows = ?, updated_at = ? WHERE id = 1`,
		day, used+landed, cloudFormatTime(now)); err != nil {
		return res, fmt.Errorf("store.LandRelayEnvelope: %w", err)
	}
	return res, nil
}
