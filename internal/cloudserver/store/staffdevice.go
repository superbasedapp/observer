package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
)

// staffdevice.go is the store half of the staff device login (L3,
// 2026-12-06; cloud fork step F003): a CLI starts a sign-in, a signed-in
// staff member approves it in the console with a NEW passkey assertion made
// for that grant, and the CLI collects, once, a staff session of its own
// (staff_sessions.method 'device'). The session is minted at collection, so
// no usable secret ever sits in the grant row: the device code is stored as
// a hash and the session's secrets are returned once.
//
// A device session is a staff session like the browser's: the same
// IntrospectStaffSession, CSRF token, authorization table and staff_actions
// attribution. Its webauthn_at is the approving assertion's time, so a write
// needs that assertion to be inside staffauth.FreshAssertionWindow exactly as
// the browser's does, and its absolute expiry runs from the approval, so it
// never outlives a browser session started by the same assertion. Revoking
// the approving passkey ends it (the introspection join), and sign-out
// (POST /staff/auth/logout) revokes it like any session.

// Staff device login limits.
const (
	// StaffDeviceTTL is how long a started sign-in waits for its approval
	// and its collection.
	StaffDeviceTTL = 10 * time.Minute
	// StaffDeviceInterval is the polling interval the CLI is told; a poll
	// sooner than this (less a second of slack) is answered slow_down.
	StaffDeviceInterval = 3 * time.Second
	// StaffDeviceMaxLive bounds the sign-ins waiting on the staff console,
	// and StaffDeviceMaxLivePerNetwork those one network may have waiting.
	// The start route is unauthenticated, so the global bound is set well
	// above what staff use: at 50 (the fork's value) ten networks could hold
	// every slot and lock staff out of the CLI (fork review CLD-1 NIT); at
	// 1000 it takes 200, and a waiting row costs one small row for 10
	// minutes. User codes stay unguessable at this count: a lookup needs a
	// signed-in staff session and hits 1000 in 20^8.
	StaffDeviceMaxLive           = 1000
	StaffDeviceMaxLivePerNetwork = 5
	// staffDeviceSweepBatch bounds the expired grants one start removes.
	staffDeviceSweepBatch = 100
)

// Staff device login errors. The token route maps each onto an RFC 8628
// error code.
var (
	// ErrStaffDeviceBusy: StaffDeviceMaxLive sign-ins are waiting.
	ErrStaffDeviceBusy = errors.New("cloudserver/store: too many staff device sign-ins are waiting")
	// ErrStaffDeviceNetworkBusy: the asking network has
	// StaffDeviceMaxLivePerNetwork sign-ins waiting.
	ErrStaffDeviceNetworkBusy = errors.New("cloudserver/store: too many staff device sign-ins from this network are waiting")
	// ErrStaffDeviceCodeTaken: the drawn user code is already waiting (the
	// caller draws again).
	ErrStaffDeviceCodeTaken = errors.New("cloudserver/store: staff device user code in use")
	// ErrStaffDevicePending: not approved yet (authorization_pending).
	ErrStaffDevicePending = errors.New("cloudserver/store: staff device sign-in not approved yet")
	// ErrStaffDeviceSlowDown: polled sooner than StaffDeviceInterval.
	ErrStaffDeviceSlowDown = errors.New("cloudserver/store: staff device sign-in polled too often")
	// ErrStaffDeviceDenied: refused in the console, or the approving staff
	// member or passkey is no longer valid (access_denied).
	ErrStaffDeviceDenied = errors.New("cloudserver/store: staff device sign-in refused")
	// ErrStaffDeviceExpired: not approved and collected in time
	// (expired_token).
	ErrStaffDeviceExpired = errors.New("cloudserver/store: staff device sign-in expired")
	// ErrStaffDeviceCollected: the session was already handed out; a second
	// collection of the same device code gets nothing (invalid_grant).
	ErrStaffDeviceCollected = errors.New("cloudserver/store: staff device sign-in already collected")
)

// StaffDeviceGrant is a staff device login as the approving staff member
// sees it: who asked, from where, until when, and its state.
type StaffDeviceGrant struct {
	UserCode  string    `json:"user_code"`
	Client    string    `json:"client"`
	Remote    string    `json:"requested_from"`
	Network   string    `json:"-"`
	CreatedAt time.Time `json:"requested_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// ApprovedBy names the staff member who approved (empty while waiting).
	ApprovedBy string    `json:"approved_by,omitempty"`
	ApprovedAt time.Time `json:"approved_at,omitzero"`
	Denied     bool      `json:"denied,omitempty"`
}

// StartStaffDeviceInput is one new sign-in.
type StartStaffDeviceInput struct {
	// DeviceHash is the hex SHA-256 of the CLI's device code.
	DeviceHash string
	UserCode   string
	Client     string
	Remote     string
	Network    string
	Now        time.Time
}

// StartStaffDeviceGrant records a new waiting sign-in, after removing a
// bounded batch of grants that expired over an hour ago and checking the
// live bounds (global and per network) under one advisory lock, so two
// starts cannot both take the last slot.
func (s *Store) StartStaffDeviceGrant(ctx context.Context, in StartStaffDeviceInput) error {
	now := nowOr(in.Now)
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sbci-staff-device', 0))`); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM staff_device_grants WHERE device_hash IN (
			   SELECT device_hash FROM staff_device_grants WHERE expires_at < $1 LIMIT $2)`,
			now.Add(-time.Hour), staffDeviceSweepBatch); err != nil {
			return fmt.Errorf("sweep: %w", err)
		}
		var live, fromNet int
		if err := tx.QueryRow(ctx,
			`SELECT count(*), count(*) FILTER (WHERE network = $2) FROM staff_device_grants
			  WHERE expires_at > $1 AND approved_at IS NULL AND denied_at IS NULL`,
			now, in.Network).Scan(&live, &fromNet); err != nil {
			return fmt.Errorf("count: %w", err)
		}
		if live >= StaffDeviceMaxLive {
			return ErrStaffDeviceBusy
		}
		if fromNet >= StaffDeviceMaxLivePerNetwork {
			return ErrStaffDeviceNetworkBusy
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO staff_device_grants (device_hash, user_code, client, remote, network, created_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			in.DeviceHash, in.UserCode, in.Client, in.Remote, in.Network, now, now.Add(StaffDeviceTTL))
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrStaffDeviceCodeTaken
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.StartStaffDeviceGrant: %w", err)
	}
	return nil
}

// staffDeviceWaiting selects a waiting, unexpired grant by user code.
const staffDeviceWaiting = `SELECT user_code, client, remote, network, created_at, expires_at
  FROM staff_device_grants
 WHERE user_code = $1 AND approved_at IS NULL AND denied_at IS NULL AND expires_at > $2`

func scanStaffDeviceGrant(row pgx.Row) (StaffDeviceGrant, error) {
	var g StaffDeviceGrant
	err := row.Scan(&g.UserCode, &g.Client, &g.Remote, &g.Network, &g.CreatedAt, &g.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return StaffDeviceGrant{}, ErrNotFound
	}
	return g, err
}

// StaffDeviceGrantByUserCode returns the waiting sign-in with userCode, or
// ErrNotFound (unknown, decided or expired: one answer).
func (s *Store) StaffDeviceGrantByUserCode(ctx context.Context, userCode string, now time.Time) (StaffDeviceGrant, error) {
	now = nowOr(now)
	var g StaffDeviceGrant
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanStaffDeviceGrant(tx.QueryRow(ctx, staffDeviceWaiting, userCode, now))
		return err
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return StaffDeviceGrant{}, ErrNotFound
		}
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.StaffDeviceGrantByUserCode: %w", err)
	}
	return g, nil
}

// BeginStaffDeviceApproval records an assertion ceremony (challenge, bound
// to the hash of rawCeremony, the ceremony cookie) for the waiting grant
// userCode and binds the grant to that ceremony and to staffID, the
// signed-in staff member: approve/finish then accepts an assertion over THIS
// challenge only, by THIS member only. A second begin replaces the binding
// (the earlier ceremony can no longer approve).
func (s *Store) BeginStaffDeviceApproval(ctx context.Context, userCode, staffID, rawCeremony string, challenge []byte, now time.Time) (StaffDeviceGrant, error) {
	if rawCeremony == "" || len(challenge) != staffauth.ChallengeBytes || staffID == "" {
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.BeginStaffDeviceApproval: %w", ErrStaffCeremonyInvalid)
	}
	now = nowOr(now)
	var g StaffDeviceGrant
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanStaffDeviceGrant(tx.QueryRow(ctx, staffDeviceWaiting+` FOR UPDATE`, userCode, now))
		if err != nil {
			return err
		}
		if err := sweepStaffCeremoniesTx(ctx, tx, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO staff_ceremonies (ceremony_hash, kind, challenge, created_at, expires_at)
			 VALUES ($1, 'assert', $2, $3, $4)`,
			hashSecret(rawCeremony), challenge, now, now.Add(StaffCeremonyTTL)); err != nil {
			return fmt.Errorf("insert ceremony: %w", err)
		}
		_, err = tx.Exec(ctx,
			`UPDATE staff_device_grants SET approve_ceremony_hash = $2, approve_staff_id = $3::uuid
			  WHERE user_code = $1 AND approved_at IS NULL AND denied_at IS NULL`,
			userCode, hashSecret(rawCeremony), staffID)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return StaffDeviceGrant{}, ErrNotFound
		}
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.BeginStaffDeviceApproval: %w", err)
	}
	return g, nil
}

// ApproveStaffDeviceInput approves a sign-in from a verified assertion.
type ApproveStaffDeviceInput struct {
	UserCode string
	// StaffID is the signed-in staff member (the session's); the asserting
	// credential must be one of theirs.
	StaffID string
	// RawCeremony is the ceremony cookie the assertion answered; it must be
	// the one approve/begin bound to this grant.
	RawCeremony  string
	CredentialID []byte
	// StoredSignCount and NewSignCount as in StartStaffSessionInput.
	StoredSignCount uint32
	NewSignCount    uint32
	Now             time.Time
}

// ApproveStaffDeviceGrant advances the asserting credential's counter (on
// the condition that it belongs to in.StaffID, is unrevoked and its counter
// did not move), approves the waiting grant bound to in.RawCeremony and
// in.StaffID, and logs device.approved naming the staff member, in one
// transaction. A credential of another staff member, a moved counter, or a
// revoked one is ErrStaffCredentialStale; a grant that is not waiting, has
// expired or is bound to another ceremony or member is ErrNotFound; either
// way nothing changes.
func (s *Store) ApproveStaffDeviceGrant(ctx context.Context, in ApproveStaffDeviceInput) (StaffDeviceGrant, error) {
	now := nowOr(in.Now)
	if in.RawCeremony == "" || in.StaffID == "" || len(in.CredentialID) == 0 {
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.ApproveStaffDeviceGrant: %w", ErrNotFound)
	}
	var g StaffDeviceGrant
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE staff_webauthn_credentials c SET sign_count = $4, last_used_at = $5
			   FROM staff_users u
			  WHERE c.credential_id = $1 AND c.staff_id = $2::uuid AND u.staff_id = c.staff_id
			    AND c.revoked_at IS NULL AND u.status = 'active' AND c.sign_count = $3`,
			in.CredentialID, in.StaffID, int64(in.StoredSignCount), int64(in.NewSignCount), now)
		if err != nil {
			return fmt.Errorf("advance counter: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrStaffCredentialStale
		}
		err = tx.QueryRow(ctx,
			`UPDATE staff_device_grants
			    SET approved_by = $2::uuid, credential_id = $3, approved_at = $4,
			        approve_ceremony_hash = NULL, approve_staff_id = NULL
			  WHERE user_code = $1 AND approved_at IS NULL AND denied_at IS NULL AND expires_at > $4
			    AND approve_ceremony_hash = $5 AND approve_staff_id = $2::uuid
			  RETURNING user_code, client, remote, network, created_at, expires_at`,
			in.UserCode, in.StaffID, in.CredentialID, now, hashSecret(in.RawCeremony)).
			Scan(&g.UserCode, &g.Client, &g.Remote, &g.Network, &g.CreatedAt, &g.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("approve: %w", err)
		}
		g.ApprovedBy, g.ApprovedAt = in.StaffID, now
		return insertStaffAction(ctx, tx, staffActionRow{
			at: now, actor: staffauth.Actor(in.StaffID), verb: staffauth.VerbDeviceApproved,
			subject: in.StaffID, target: staffDeviceTarget(g),
			detail: map[string]any{"requested_from": g.Remote, "credential": hex.EncodeToString(credentialTag(in.CredentialID))},
			reason: "staff device login approved with a new passkey assertion", result: "ok",
		})
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrStaffCredentialStale):
			return StaffDeviceGrant{}, ErrStaffCredentialStale
		case errors.Is(err, ErrNotFound):
			return StaffDeviceGrant{}, ErrNotFound
		}
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.ApproveStaffDeviceGrant: %w", err)
	}
	return g, nil
}

// DenyStaffDeviceGrant refuses the waiting sign-in userCode as staffID and
// logs device.denied. A grant that is not waiting is ErrNotFound.
func (s *Store) DenyStaffDeviceGrant(ctx context.Context, userCode, staffID string, now time.Time) (StaffDeviceGrant, error) {
	now = nowOr(now)
	var g StaffDeviceGrant
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`UPDATE staff_device_grants
			    SET denied_by = $2::uuid, denied_at = $3, approve_ceremony_hash = NULL, approve_staff_id = NULL
			  WHERE user_code = $1 AND approved_at IS NULL AND denied_at IS NULL AND expires_at > $3
			  RETURNING user_code, client, remote, network, created_at, expires_at`,
			userCode, staffID, now).Scan(&g.UserCode, &g.Client, &g.Remote, &g.Network, &g.CreatedAt, &g.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("deny: %w", err)
		}
		g.Denied = true
		return insertStaffAction(ctx, tx, staffActionRow{
			at: now, actor: staffauth.Actor(staffID), verb: staffauth.VerbDeviceDenied,
			subject: staffID, target: staffDeviceTarget(g),
			detail: map[string]any{"requested_from": g.Remote},
			reason: "staff device login refused", result: "ok",
		})
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return StaffDeviceGrant{}, ErrNotFound
		}
		return StaffDeviceGrant{}, fmt.Errorf("cloudserver/store.DenyStaffDeviceGrant: %w", err)
	}
	return g, nil
}

// staffDeviceTarget is a grant's staff_actions target: the client it named.
func staffDeviceTarget(g StaffDeviceGrant) string {
	return "device:" + g.Client
}

// CollectStaffDeviceInput is one poll of the token route.
type CollectStaffDeviceInput struct {
	DeviceHash string
	// CollectedFrom is the polling address (logged beside the asking one).
	CollectedFrom string
	// TTL is the browser session's absolute life (the device session's runs
	// from the approval, capped at MaxStaffSessionTTL); IdleTTL its idle
	// window.
	TTL     time.Duration
	IdleTTL time.Duration
	Now     time.Time
}

// StaffDeviceSession is a collected device login: the session (raw secrets,
// returned once) and who it is for.
type StaffDeviceSession struct {
	StaffSession
	DisplayName string
	AssertedAt  time.Time
}

// CollectStaffDeviceGrant answers one poll. A waiting grant records the poll
// and answers ErrStaffDevicePending (or ErrStaffDeviceSlowDown when polled
// sooner than StaffDeviceInterval); a denied, expired or collected one its
// error. An approved one mints the staff session (method device, webauthn_at
// the approval, expiry the approval plus TTL), stamps the grant collected and
// logs session.started naming the staff member, in one transaction, so a
// device code yields at most one session. The approving member must still be
// active and the approving passkey unrevoked, or the poll is
// ErrStaffDeviceDenied.
func (s *Store) CollectStaffDeviceGrant(ctx context.Context, in CollectStaffDeviceInput) (StaffDeviceSession, error) {
	now := nowOr(in.Now)
	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultStaffSessionTTL
	}
	if ttl > MaxStaffSessionTTL {
		ttl = MaxStaffSessionTTL
	}
	idle := in.IdleTTL
	if idle <= 0 {
		idle = DefaultStaffSessionIdleTTL
	}
	rawSession, err := randToken()
	if err != nil {
		return StaffDeviceSession{}, fmt.Errorf("cloudserver/store.CollectStaffDeviceGrant: rand session: %w", err)
	}
	rawCSRF, err := randToken()
	if err != nil {
		return StaffDeviceSession{}, fmt.Errorf("cloudserver/store.CollectStaffDeviceGrant: rand csrf: %w", err)
	}
	var out StaffDeviceSession
	var answer error // a poll answer that still commits (the poll time)
	err = s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var g StaffDeviceGrant
		var approvedBy *string
		var credID []byte
		var approvedAt, deniedAt, collectedAt, lastPoll *time.Time
		err := tx.QueryRow(ctx,
			`SELECT user_code, client, remote, network, created_at, expires_at,
			        approved_by::text, credential_id, approved_at, denied_at, collected_at, last_poll_at
			   FROM staff_device_grants WHERE device_hash = $1 FOR UPDATE`, in.DeviceHash).
			Scan(&g.UserCode, &g.Client, &g.Remote, &g.Network, &g.CreatedAt, &g.ExpiresAt,
				&approvedBy, &credID, &approvedAt, &deniedAt, &collectedAt, &lastPoll)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read grant: %w", err)
		}
		switch {
		case collectedAt != nil:
			return ErrStaffDeviceCollected
		case deniedAt != nil:
			return ErrStaffDeviceDenied
		case !now.Before(g.ExpiresAt):
			return ErrStaffDeviceExpired
		case approvedAt == nil:
			answer = ErrStaffDevicePending
			if lastPoll != nil && now.Sub(*lastPoll) < StaffDeviceInterval-time.Second {
				answer = ErrStaffDeviceSlowDown
			}
			_, err := tx.Exec(ctx, `UPDATE staff_device_grants SET last_poll_at = $2 WHERE device_hash = $1`, in.DeviceHash, now)
			return err
		}
		expires := approvedAt.Add(ttl)
		if !expires.After(now) {
			return ErrStaffDeviceExpired
		}
		idleExpires := now.Add(idle)
		if idleExpires.After(expires) {
			idleExpires = expires
		}
		var role, name string
		err = tx.QueryRow(ctx,
			`INSERT INTO staff_sessions
			   (session_hash, staff_id, credential_id, csrf_hash, webauthn_at, created_at, last_seen_at, idle_expires_at, expires_at, method)
			 SELECT $1, u.staff_id, c.credential_id, $4, $5, $6, $6, $7, $8, 'device'
			   FROM staff_users u JOIN staff_webauthn_credentials c ON c.staff_id = u.staff_id
			  WHERE u.staff_id = $2::uuid AND c.credential_id = $3 AND u.status = 'active' AND c.revoked_at IS NULL
			 RETURNING (SELECT staff_role FROM staff_users WHERE staff_id = $2::uuid),
			           (SELECT display_name FROM staff_users WHERE staff_id = $2::uuid)`,
			hashSecret(rawSession), *approvedBy, credID, hashSecret(rawCSRF), *approvedAt, now, idleExpires, expires).
			Scan(&role, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStaffDeviceDenied
		}
		if err != nil {
			return fmt.Errorf("insert session: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE staff_device_grants SET collected_at = $2 WHERE device_hash = $1`, in.DeviceHash, now); err != nil {
			return fmt.Errorf("collect: %w", err)
		}
		if err := insertStaffAction(ctx, tx, staffActionRow{
			at: now, actor: staffauth.Actor(*approvedBy), verb: staffauth.VerbSessionStarted,
			subject: *approvedBy, target: staffDeviceTarget(g),
			detail: map[string]any{"method": "device", "requested_from": g.Remote, "collected_from": in.CollectedFrom},
			reason: "staff device login collected (approved with a passkey)", result: "ok",
		}); err != nil {
			return err
		}
		out = StaffDeviceSession{
			StaffSession: StaffSession{StaffID: *approvedBy, Role: staffauth.Role(role), RawSession: rawSession, RawCSRF: rawCSRF, ExpiresAt: expires},
			DisplayName:  name, AssertedAt: *approvedAt,
		}
		return nil
	})
	if err != nil {
		for _, known := range []error{ErrNotFound, ErrStaffDeviceCollected, ErrStaffDeviceDenied, ErrStaffDeviceExpired} {
			if errors.Is(err, known) {
				return StaffDeviceSession{}, known
			}
		}
		return StaffDeviceSession{}, fmt.Errorf("cloudserver/store.CollectStaffDeviceGrant: %w", err)
	}
	if answer != nil {
		return StaffDeviceSession{}, answer
	}
	return out, nil
}
