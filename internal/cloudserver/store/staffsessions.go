package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
)

// staffsessions.go is the operator's view of a staff member's live sessions
// (fork review CLD-1, `observer-cloud staff sessions` and `staff
// end-sessions`): a CLI device sign-in lives as long as a browser session, so
// the operator can list a member's sessions by method and end them without
// revoking the passkey that approved them.

// StaffSessionRow is one live staff session as the operator lists it: how it
// was minted and its times, never its secret.
type StaffSessionRow struct {
	// Method is staffauth.MethodWebAuthn or staffauth.MethodDevice.
	Method string `json:"method"`
	// Credential is the first bytes of the passkey's id, hex (the tag the
	// action log uses).
	Credential    string    `json:"credential"`
	CreatedAt     time.Time `json:"created_at"`
	AssertedAt    time.Time `json:"asserted_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	IdleExpiresAt time.Time `json:"idle_expires_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// staffMemberExists reports whether staffID names a staff member.
func staffMemberExists(ctx context.Context, tx pgx.Tx, staffID string) error {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM staff_users WHERE staff_id = $1::uuid`, staffID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// ListStaffSessions returns staffID's live sessions (unrevoked, inside both
// windows at now), newest first. ErrNotFound when staffID names no staff
// member.
func (s *Store) ListStaffSessions(ctx context.Context, staffID string, now time.Time) ([]StaffSessionRow, error) {
	now = nowOr(now)
	var out []StaffSessionRow
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := staffMemberExists(ctx, tx, staffID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx,
			`SELECT method, credential_id, created_at, webauthn_at, last_seen_at, idle_expires_at, expires_at
			   FROM staff_sessions
			  WHERE staff_id = $1::uuid AND revoked_at IS NULL AND expires_at > $2 AND idle_expires_at > $2
			  ORDER BY created_at DESC`, staffID, now)
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var r StaffSessionRow
			var cred []byte
			if err := rows.Scan(&r.Method, &cred, &r.CreatedAt, &r.AssertedAt, &r.LastSeenAt, &r.IdleExpiresAt, &r.ExpiresAt); err != nil {
				return fmt.Errorf("scan session: %w", err)
			}
			r.Credential = hex.EncodeToString(credentialTag(cred))
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("cloudserver/store.ListStaffSessions: %w", err)
	}
	return out, nil
}

// EndStaffSessions revokes staffID's live sessions minted by method
// (staffauth.MethodDevice or staffauth.MethodWebAuthn; "" ends every
// method) and logs one session.ended row with reason, in one transaction. It
// returns how many it ended (0 is not an error). ErrNotFound when staffID
// names no staff member. The passkeys stay valid: the member signs in again.
func (s *Store) EndStaffSessions(ctx context.Context, staffID, method, reason string, now time.Time) (int, error) {
	reason, err := staffauth.ValidateReason(reason)
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.EndStaffSessions: %w", err)
	}
	if method != "" && method != staffauth.MethodDevice && method != staffauth.MethodWebAuthn {
		return 0, fmt.Errorf("cloudserver/store.EndStaffSessions: unknown session method %q", method)
	}
	now = nowOr(now)
	ended := 0
	err = s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := staffMemberExists(ctx, tx, staffID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`UPDATE staff_sessions SET revoked_at = $2
			  WHERE staff_id = $1::uuid AND revoked_at IS NULL AND expires_at > $2
			    AND ($3 = '' OR method = $3)`, staffID, now, method)
		if err != nil {
			return fmt.Errorf("end sessions: %w", err)
		}
		ended = int(tag.RowsAffected())
		which := method
		if which == "" {
			which = "all"
		}
		return insertStaffAction(ctx, tx, staffActionRow{
			at: now, actor: staffauth.ActorOperator, verb: staffauth.VerbSessionEnded,
			subject: staffID, target: "sessions:" + which,
			detail: map[string]any{"ended": ended}, reason: reason, result: "ok",
		})
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("cloudserver/store.EndStaffSessions: %w", err)
	}
	return ended, nil
}
