package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// relay.go is the ONE SQL seam of the sealed cloud-session relay (cloud
// migration 0163, lane CCP-C; docs/cloud-sessions.md "Individual delivery
// through the sealed relay"). Every method but the put-token lookup and the
// sweep runs in the owner's tenant transaction (RLS), so one account can never
// reach another's inbox or frames. The tables hold ciphertext only: nothing
// here can read a frame's content, and there is no column to put plaintext in.

// Relay errors.
var (
	// ErrRelayNoInbox: the account has no active relay inbox.
	ErrRelayNoInbox = errors.New("cloudserver/store: no active relay inbox")
	// ErrRelayInboxFull: the inbox is at its frame or byte cap.
	ErrRelayInboxFull = errors.New("cloudserver/store: relay inbox is full")
	// ErrRelayTokenUnknown: no inbox holds this put-token hash.
	ErrRelayTokenUnknown = errors.New("cloudserver/store: unknown relay token")
)

// RelayInbox is one account's relay inbox (never the token hash).
type RelayInbox struct {
	InboxID         string
	AccountID       string
	DeviceID        string
	KeyID           string
	PublicKey       []byte
	ConsentVersion  string
	CreatedAt       time.Time
	TokenExpiresAt  time.Time
	LastPutAt       *time.Time
	PutCount        int64
	PendingFrames   int64
	PendingBytes    int64
	OldestPendingAt *time.Time
}

// RelayInboxRegistration is the input to RegisterRelayInbox.
type RelayInboxRegistration struct {
	AccountID      string
	DeviceID       string
	KeyID          string
	PublicKey      []byte
	TokenHash      string
	ConsentVersion string
	TokenExpiresAt time.Time
}

// RegisterRelayInbox makes reg the account's one active inbox. Any earlier
// active inbox is revoked and its waiting frames are deleted in the same
// transaction (they were sealed to the earlier key, so a re-registration with
// a new key could never open them, and the earlier token stops working at
// once).
func (s *Store) RegisterRelayInbox(ctx context.Context, reg RelayInboxRegistration, now time.Time) (RelayInbox, int64, error) {
	var (
		out     RelayInbox
		dropped int64
	)
	err := s.WithAccount(ctx, reg.AccountID, func(ctx context.Context, tx pgx.Tx) error {
		ct, e := tx.Exec(ctx,
			`DELETE FROM relay_frames f USING relay_inboxes i
			  WHERE f.inbox_id = i.inbox_id AND i.account_id = $1::uuid AND i.revoked_at IS NULL`,
			reg.AccountID)
		if e != nil {
			return fmt.Errorf("drop earlier frames: %w", e)
		}
		dropped = ct.RowsAffected()
		if _, e := tx.Exec(ctx,
			`UPDATE relay_inboxes SET revoked_at = $2 WHERE account_id = $1::uuid AND revoked_at IS NULL`,
			reg.AccountID, now); e != nil {
			return fmt.Errorf("revoke earlier inbox: %w", e)
		}
		e = tx.QueryRow(ctx,
			`INSERT INTO relay_inboxes (account_id, device_id, key_id, public_key, token_hash, consent_version, created_at, token_expires_at)
			 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)
			 RETURNING inbox_id::text, created_at`,
			reg.AccountID, reg.DeviceID, reg.KeyID, reg.PublicKey, reg.TokenHash, reg.ConsentVersion, now, reg.TokenExpiresAt,
		).Scan(&out.InboxID, &out.CreatedAt)
		if e != nil {
			return fmt.Errorf("insert inbox: %w", e)
		}
		out.AccountID, out.DeviceID, out.KeyID, out.PublicKey = reg.AccountID, reg.DeviceID, reg.KeyID, reg.PublicKey
		out.ConsentVersion, out.TokenExpiresAt = reg.ConsentVersion, reg.TokenExpiresAt
		return nil
	})
	if err != nil {
		return RelayInbox{}, 0, fmt.Errorf("cloudserver/store.RegisterRelayInbox: %w", err)
	}
	return out, dropped, nil
}

// RelayInboxStatus returns the account's active inbox with its waiting-frame
// counts, or ErrRelayNoInbox.
func (s *Store) RelayInboxStatus(ctx context.Context, accountID string) (RelayInbox, error) {
	var out RelayInbox
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT i.inbox_id::text, i.account_id::text, i.device_id::text, i.key_id, i.public_key, i.consent_version,
			        i.created_at, i.token_expires_at, i.last_put_at, i.put_count,
			        count(f.frame_id), COALESCE(sum(f.size_bytes), 0), min(f.created_at)
			   FROM relay_inboxes i
			   LEFT JOIN relay_frames f ON f.inbox_id = i.inbox_id
			  WHERE i.account_id = $1::uuid AND i.revoked_at IS NULL
			  GROUP BY i.inbox_id`,
			accountID).Scan(&out.InboxID, &out.AccountID, &out.DeviceID, &out.KeyID, &out.PublicKey, &out.ConsentVersion,
			&out.CreatedAt, &out.TokenExpiresAt, &out.LastPutAt, &out.PutCount,
			&out.PendingFrames, &out.PendingBytes, &out.OldestPendingAt)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrRelayNoInbox
		}
		return e
	})
	if errors.Is(err, ErrRelayNoInbox) {
		return RelayInbox{}, ErrRelayNoInbox
	}
	if err != nil {
		return RelayInbox{}, fmt.Errorf("cloudserver/store.RelayInboxStatus: %w", err)
	}
	return out, nil
}

// RevokeRelayInbox turns the account's relay off: the active inbox is revoked
// (its token stops working) and every frame waiting in it is deleted. It
// reports whether an inbox was active and how many frames were deleted.
func (s *Store) RevokeRelayInbox(ctx context.Context, accountID string, now time.Time) (bool, int64, error) {
	var (
		revoked bool
		dropped int64
	)
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		ct, e := tx.Exec(ctx,
			`DELETE FROM relay_frames f USING relay_inboxes i
			  WHERE f.inbox_id = i.inbox_id AND i.account_id = $1::uuid AND i.revoked_at IS NULL`,
			accountID)
		if e != nil {
			return fmt.Errorf("delete frames: %w", e)
		}
		dropped = ct.RowsAffected()
		ct, e = tx.Exec(ctx,
			`UPDATE relay_inboxes SET revoked_at = $2 WHERE account_id = $1::uuid AND revoked_at IS NULL`,
			accountID, now)
		if e != nil {
			return fmt.Errorf("revoke inbox: %w", e)
		}
		revoked = ct.RowsAffected() > 0
		return nil
	})
	if err != nil {
		return false, 0, fmt.Errorf("cloudserver/store.RevokeRelayInbox: %w", err)
	}
	return revoked, dropped, nil
}

// RelayTokenInbox is what the put route learns from a token hash.
type RelayTokenInbox struct {
	InboxID        string
	AccountID      string
	KeyID          string
	TokenExpiresAt time.Time
	Revoked        bool
	AccountStatus  string
}

// ResolveRelayToken looks a put token's hash up through the SECURITY DEFINER
// bootstrap function (the VM holds no device credential). ErrRelayTokenUnknown
// when no inbox, active or revoked, carries it.
func (s *Store) ResolveRelayToken(ctx context.Context, tokenHash string) (RelayTokenInbox, error) {
	var out RelayTokenInbox
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var revokedAt *time.Time
		e := tx.QueryRow(ctx,
			`SELECT inbox_id::text, account_id::text, key_id, token_expires_at, revoked_at, account_status
			   FROM sbci_relay_resolve_token($1)`, tokenHash).Scan(
			&out.InboxID, &out.AccountID, &out.KeyID, &out.TokenExpiresAt, &revokedAt, &out.AccountStatus)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrRelayTokenUnknown
		}
		out.Revoked = revokedAt != nil
		return e
	})
	if errors.Is(err, ErrRelayTokenUnknown) {
		return RelayTokenInbox{}, ErrRelayTokenUnknown
	}
	if err != nil {
		return RelayTokenInbox{}, fmt.Errorf("cloudserver/store.ResolveRelayToken: %w", err)
	}
	return out, nil
}

// RelayPutLimits are the caps PutRelayFrame enforces inside its transaction.
type RelayPutLimits struct {
	MaxPendingFrames int64
	MaxPendingBytes  int64
	Retention        time.Duration
}

// PutRelayFrame appends one sealed frame to the inbox. The inbox row is
// locked first, so concurrent puts cannot both pass the caps. ErrRelayNoInbox
// when the inbox was revoked meanwhile; ErrRelayInboxFull at a cap.
func (s *Store) PutRelayFrame(ctx context.Context, accountID, inboxID, keyID string, frame []byte, lim RelayPutLimits, now time.Time) (string, time.Time, error) {
	var (
		id      string
		expires = now.Add(lim.Retention)
	)
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		var one int
		e := tx.QueryRow(ctx,
			`SELECT 1 FROM relay_inboxes
			  WHERE inbox_id = $1::uuid AND account_id = $2::uuid AND revoked_at IS NULL AND key_id = $3
			  FOR UPDATE`, inboxID, accountID, keyID).Scan(&one)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrRelayNoInbox
		}
		if e != nil {
			return fmt.Errorf("lock inbox: %w", e)
		}
		var frames, bytes int64
		if e := tx.QueryRow(ctx,
			`SELECT count(*), COALESCE(sum(size_bytes), 0) FROM relay_frames WHERE inbox_id = $1::uuid`,
			inboxID).Scan(&frames, &bytes); e != nil {
			return fmt.Errorf("count frames: %w", e)
		}
		if frames+1 > lim.MaxPendingFrames || bytes+int64(len(frame)) > lim.MaxPendingBytes {
			return ErrRelayInboxFull
		}
		if e := tx.QueryRow(ctx,
			`INSERT INTO relay_frames (inbox_id, account_id, key_id, ciphertext, size_bytes, created_at, expires_at)
			 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7) RETURNING frame_id::text`,
			inboxID, accountID, keyID, frame, len(frame), now, expires).Scan(&id); e != nil {
			return fmt.Errorf("insert frame: %w", e)
		}
		_, e = tx.Exec(ctx,
			`UPDATE relay_inboxes SET last_put_at = $2, put_count = put_count + 1 WHERE inbox_id = $1::uuid`,
			inboxID, now)
		return e
	})
	switch {
	case errors.Is(err, ErrRelayNoInbox), errors.Is(err, ErrRelayInboxFull):
		return "", time.Time{}, err
	case err != nil:
		return "", time.Time{}, fmt.Errorf("cloudserver/store.PutRelayFrame: %w", err)
	}
	return id, expires, nil
}

// RelayFrame is one pulled frame.
type RelayFrame struct {
	FrameID    string
	KeyID      string
	Ciphertext []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// ErrRelayKeyElsewhere: the node named a key that is not the account's active
// inbox key (another computer on the account registered after it, or its key
// was replaced). Lane CCP-INT finding D1: the node must stop, not pull or
// delete another key's frames.
var ErrRelayKeyElsewhere = errors.New("cloudserver/store: the relay inbox is registered to another key")

// activeRelayKey checks, inside tx, that keyID is the account's active inbox
// key: ErrRelayNoInbox when there is no active inbox, ErrRelayKeyElsewhere
// when it holds another key.
func activeRelayKey(ctx context.Context, tx pgx.Tx, accountID, keyID string) error {
	var active string
	e := tx.QueryRow(ctx,
		`SELECT key_id FROM relay_inboxes WHERE account_id = $1::uuid AND revoked_at IS NULL`, accountID).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrRelayNoInbox
	}
	if e != nil {
		return fmt.Errorf("active inbox: %w", e)
	}
	if active != keyID {
		return ErrRelayKeyElsewhere
	}
	return nil
}

// PullRelayFrames leases up to maxFrames waiting frames of the account's
// active inbox, filed under keyID (the node's own key; ErrRelayKeyElsewhere
// when the active inbox holds another key, ErrRelayNoInbox when there is
// none), oldest first, stopping once maxBytes is reached (one frame is always
// returned when one waits). A leased frame is hidden from the next pull until
// its lease lapses, so a node that crashed before acking gets it again.
// Expired frames are never returned.
func (s *Store) PullRelayFrames(ctx context.Context, accountID, keyID string, maxFrames int, maxBytes int64, lease time.Duration, now time.Time) ([]RelayFrame, error) {
	var out []RelayFrame
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		if e := activeRelayKey(ctx, tx, accountID, keyID); e != nil {
			return e
		}
		rows, e := tx.Query(ctx,
			`SELECT f.frame_id::text, f.key_id, f.ciphertext, f.created_at, f.expires_at
			   FROM relay_frames f
			   JOIN relay_inboxes i ON i.inbox_id = f.inbox_id
			  WHERE i.account_id = $1::uuid AND i.revoked_at IS NULL AND i.key_id = $4 AND f.key_id = $4
			    AND f.expires_at > $2
			    AND (f.leased_until IS NULL OR f.leased_until <= $2)
			  ORDER BY f.created_at, f.frame_id
			  LIMIT $3
			  FOR UPDATE OF f SKIP LOCKED`,
			accountID, now, maxFrames, keyID)
		if e != nil {
			return fmt.Errorf("select frames: %w", e)
		}
		var total int64
		for rows.Next() {
			var f RelayFrame
			if e := rows.Scan(&f.FrameID, &f.KeyID, &f.Ciphertext, &f.CreatedAt, &f.ExpiresAt); e != nil {
				rows.Close()
				return fmt.Errorf("scan frame: %w", e)
			}
			if len(out) > 0 && total+int64(len(f.Ciphertext)) > maxBytes {
				break
			}
			total += int64(len(f.Ciphertext))
			out = append(out, f)
		}
		rows.Close()
		if e := rows.Err(); e != nil {
			return fmt.Errorf("frames: %w", e)
		}
		for _, f := range out {
			if _, e := tx.Exec(ctx,
				`UPDATE relay_frames SET leased_until = $2 WHERE frame_id = $1::uuid`,
				f.FrameID, now.Add(lease)); e != nil {
				return fmt.Errorf("lease frame: %w", e)
			}
		}
		return nil
	})
	if errors.Is(err, ErrRelayKeyElsewhere) || errors.Is(err, ErrRelayNoInbox) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.PullRelayFrames: %w", err)
	}
	return out, nil
}

// AckRelayFrames deletes the named frames of the account filed under keyID,
// the node's own key (the node has landed or refused them). The key must be
// the active inbox's (ErrRelayKeyElsewhere otherwise, and nothing is
// deleted). Ids that are not the account's or the key's, or are already gone,
// are ignored; the count is what was deleted.
func (s *Store) AckRelayFrames(ctx context.Context, accountID, keyID string, frameIDs []string) (int64, error) {
	if len(frameIDs) == 0 {
		return 0, nil
	}
	var n int64
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		if e := activeRelayKey(ctx, tx, accountID, keyID); e != nil {
			return e
		}
		ct, e := tx.Exec(ctx,
			`DELETE FROM relay_frames WHERE account_id = $1::uuid AND key_id = $3 AND frame_id = ANY($2::uuid[])`,
			accountID, frameIDs, keyID)
		if e != nil {
			var pgErr *pgconn.PgError
			if errors.As(e, &pgErr) && pgErr.Code == "22P02" { // invalid uuid text
				return fmt.Errorf("ack: %w", ErrRelayBadFrameID)
			}
			return fmt.Errorf("ack: %w", e)
		}
		n = ct.RowsAffected()
		return nil
	})
	if err != nil {
		for _, sentinel := range []error{ErrRelayBadFrameID, ErrRelayKeyElsewhere, ErrRelayNoInbox} {
			if errors.Is(err, sentinel) {
				return 0, sentinel
			}
		}
		return 0, fmt.Errorf("cloudserver/store.AckRelayFrames: %w", err)
	}
	return n, nil
}

// ErrRelayBadFrameID is an ack naming a value that is not a frame id.
var ErrRelayBadFrameID = errors.New("cloudserver/store: not a relay frame id")

// SweepExpiredRelayFrames deletes every relay frame past its expires_at,
// across tenants, through the SECURITY DEFINER sweep (the retention limit:
// a frame the node never collected is gone after cloudrelay.Retention), and
// every revoked inbox record whose put token has expired (lane CCP-INT
// finding D7). It returns the rows deleted.
func (s *Store) SweepExpiredRelayFrames(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var deleted int
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT sbci_sweep_expired_relay_frames($1)`, now).Scan(&deleted)
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.SweepExpiredRelayFrames: %w", err)
	}
	return deleted, nil
}
