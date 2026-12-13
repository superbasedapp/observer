package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// The pseudonymous baseline-telemetry lane (migration 0160; telemetry plan Step
// 5.2, revised 2026-10-17). A machine authenticates with its cloud device key
// alone — no account — so every row here is keyed by an install id derived from
// the device thumbprint, and every query names that id explicitly. The API
// derives the id from a verified telemetry token, never from a request field.

// DefaultTelemetryTokenTTL bounds a telemetry token; the client re-exchanges.
const DefaultTelemetryTokenTTL = 1 * time.Hour

// Telemetry retention (plan §5.2): events 24 months, deep-only events 90 days,
// quarantine 30 days. An install that never uploaded is pruned after 7 days.
// The sweep definer sbci_sweep_telemetry (cloud fork-track F005) applies the
// same windows; TestTelemetrySweepWindowsMatchTheDefiner pins the two.
const (
	TelemetryEventRetention      = 730 * 24 * time.Hour
	TelemetryDeepRetention       = 90 * 24 * time.Hour
	TelemetryQuarantineRetention = 30 * 24 * time.Hour
	TelemetryIdleInstallTTL      = 7 * 24 * time.Hour
)

var (
	// ErrTelemetryInstallRevoked: the device's telemetry install was revoked
	// (rotation); the client must create a new device key.
	ErrTelemetryInstallRevoked = errors.New("cloudserver/store: telemetry install revoked")
	// ErrTelemetryInstallCap: the global new-installs-per-hour cap is reached.
	ErrTelemetryInstallCap = errors.New("cloudserver/store: telemetry new-install cap reached")
	// ErrTelemetryInstallUnknown: the exchange asked not to create an install
	// (NoCreate) and none exists for this device key. The nonce is still
	// consumed.
	ErrTelemetryInstallUnknown = errors.New("cloudserver/store: telemetry install unknown")
	// ErrTelemetryBatchForeign: the batch uuid already belongs to another install.
	ErrTelemetryBatchForeign = errors.New("cloudserver/store: telemetry batch belongs to another install")
	// ErrTelemetryBadTier: an unknown tier, or deep without a valid disclosure digest.
	ErrTelemetryBadTier = errors.New("cloudserver/store: telemetry tier invalid")
)

// TelemetryInstallID derives the public install id from a device thumbprint:
// "inst-" + the first 12 hex of sha256("install-id" || thumbprint). Stable per
// device key; a new key is a new install (reset orphans prior history).
func TelemetryInstallID(thumbprint string) string {
	sum := sha256.Sum256([]byte("install-id" + thumbprint))
	return "inst-" + hex.EncodeToString(sum[:])[:12]
}

// TelemetryExchangeInput is a fully verified pseudonymous exchange: the API has
// checked the device's Ed25519 signature over the telemetry signing input.
type TelemetryExchangeInput struct {
	PublicKey []byte
	RawNonce  string
	TokenTTL  time.Duration
	// NewInstallsPerHour caps first-sight installs across the whole service
	// (abuse bound for an unauthenticated create path). 0 disables the cap.
	NewInstallsPerHour int
	// NoCreate refuses to create an install on first sight: the exchange then
	// answers ErrTelemetryInstallUnknown instead. A client asking for its own
	// data, or deleting it, sets this so the request never registers it; the
	// API also sets it while the telemetry kill switch is engaged.
	NoCreate bool
	Now      time.Time
}

// TelemetryExchangeResult is what the client receives.
type TelemetryExchangeResult struct {
	InstallID  string
	Thumbprint string
	Token      string
	ExpiresAt  time.Time
	Tier       string
	Created    bool
}

// TelemetryExchange consumes the nonce single-use, creates the install on first
// sight (under the global new-install cap) unless NoCreate is set, and mints a
// telemetry-only token.
func (s *Store) TelemetryExchange(ctx context.Context, in TelemetryExchangeInput) (TelemetryExchangeResult, error) {
	ttl := in.TokenTTL
	if ttl <= 0 {
		ttl = DefaultTelemetryTokenTTL
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	rawToken, err := randToken()
	if err != nil {
		return TelemetryExchangeResult{}, fmt.Errorf("cloudserver/store.TelemetryExchange: rand token: %w", err)
	}
	thumb := Thumbprint(in.PublicKey)
	res := TelemetryExchangeResult{InstallID: TelemetryInstallID(thumb), Thumbprint: thumb, Token: rawToken}
	unknown := false

	err = s.WithTelemetryInstall(ctx, res.InstallID, func(ctx context.Context, tx pgx.Tx) error {
		var nonceID string
		e := tx.QueryRow(ctx,
			`UPDATE exchange_nonces SET consumed_at = $2
			  WHERE nonce_hash = $1 AND consumed_at IS NULL AND expires_at > $2
			  RETURNING id::text`,
			hashSecret(in.RawNonce), now).Scan(&nonceID)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrNonceInvalid
		}
		if e != nil {
			return fmt.Errorf("consume nonce: %w", e)
		}

		var revokedAt *time.Time
		e = tx.QueryRow(ctx,
			`SELECT tier, revoked_at FROM telemetry_installs WHERE install_id = $1`,
			res.InstallID).Scan(&res.Tier, &revokedAt)
		switch {
		case errors.Is(e, pgx.ErrNoRows) && in.NoCreate:
			// Commit the consumed nonce, create nothing, mint nothing.
			unknown = true
			return nil
		case errors.Is(e, pgx.ErrNoRows):
			if in.NewInstallsPerHour > 0 {
				// Serialize first-sight creates so concurrent exchanges cannot
				// overshoot the cap between the count and the insert.
				if _, e2 := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('sbci_telemetry_new_install'))`); e2 != nil {
					return fmt.Errorf("install cap lock: %w", e2)
				}
				// A count across installs: the definer, since this
				// transaction sees only its own install (F005).
				var recent int64
				if e2 := tx.QueryRow(ctx,
					`SELECT sbci_telemetry_installs_since($1)`,
					now.Add(-time.Hour)).Scan(&recent); e2 != nil {
					return fmt.Errorf("count new installs: %w", e2)
				}
				if recent >= int64(in.NewInstallsPerHour) {
					return ErrTelemetryInstallCap
				}
			}
			ct, e2 := tx.Exec(ctx,
				`INSERT INTO telemetry_installs (install_id, public_key, thumbprint, created_at, last_seen_at)
				 VALUES ($1, $2, $3, $4, $4) ON CONFLICT (install_id) DO NOTHING`,
				res.InstallID, in.PublicKey, thumb, now)
			if e2 != nil {
				return fmt.Errorf("create install: %w", e2)
			}
			res.Created = ct.RowsAffected() == 1
			res.Tier = contract.TierBaseline
		case e != nil:
			return fmt.Errorf("lookup install: %w", e)
		default:
			if revokedAt != nil {
				return ErrTelemetryInstallRevoked
			}
		}

		if e2 := tx.QueryRow(ctx,
			`INSERT INTO telemetry_tokens (token_hash, install_id, created_at, expires_at)
			 VALUES ($1, $2, $3, $4) RETURNING expires_at`,
			hashSecret(rawToken), res.InstallID, now, now.Add(ttl)).Scan(&res.ExpiresAt); e2 != nil {
			return fmt.Errorf("mint token: %w", e2)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNonceInvalid) || errors.Is(err, ErrTelemetryInstallRevoked) || errors.Is(err, ErrTelemetryInstallCap) {
			return TelemetryExchangeResult{}, err
		}
		return TelemetryExchangeResult{}, fmt.Errorf("cloudserver/store.TelemetryExchange: %w", err)
	}
	if unknown {
		return TelemetryExchangeResult{}, ErrTelemetryInstallUnknown
	}
	return res, nil
}

// TelemetryPrincipal is the install behind a telemetry token.
type TelemetryPrincipal struct {
	InstallID  string
	PublicKey  []byte
	Thumbprint string
	Tier       string
	DeepDigest string
	Valid      bool // token unexpired + unrevoked, install unrevoked
}

// IntrospectTelemetryToken resolves a raw telemetry token. ErrNotFound for an
// unknown token (including every account API token: the planes never overlap).
func (s *Store) IntrospectTelemetryToken(ctx context.Context, rawToken string, now time.Time) (TelemetryPrincipal, error) {
	var p TelemetryPrincipal
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var (
			expires                time.Time
			tokRevoked, insRevoked *time.Time
			deep                   *string
		)
		// The bearer lookup runs before the install is known, so it is the
		// definer (F005); the system transaction itself sees no install row.
		e := tx.QueryRow(ctx,
			`SELECT install_id, public_key, thumbprint, tier, deep_digest,
			        expires_at, token_revoked_at, install_revoked_at
			   FROM sbci_introspect_telemetry_token($1)`,
			hashSecret(rawToken)).Scan(&p.InstallID, &p.PublicKey, &p.Thumbprint, &p.Tier, &deep,
			&expires, &tokRevoked, &insRevoked)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return fmt.Errorf("introspect: %w", e)
		}
		if deep != nil {
			p.DeepDigest = *deep
		}
		p.Valid = tokRevoked == nil && insRevoked == nil && now.Before(expires)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TelemetryPrincipal{}, err
		}
		return TelemetryPrincipal{}, fmt.Errorf("cloudserver/store.IntrospectTelemetryToken: %w", err)
	}
	return p, nil
}

// RecordTelemetryJTI inserts a cloudpop jti into the install's replay cache and
// reports a REPLAY (a live entry already present). Expired entries are reused.
func (s *Store) RecordTelemetryJTI(ctx context.Context, installID, jti string, expiresAt, now time.Time) (replay bool, err error) {
	err = s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		ct, e := tx.Exec(ctx,
			`INSERT INTO telemetry_pop_replay (install_id, jti, expires_at)
			 VALUES ($1, $2, $3)
			 ON CONFLICT (install_id, jti) DO UPDATE SET expires_at = EXCLUDED.expires_at, created_at = now()
			 WHERE telemetry_pop_replay.expires_at < $4`,
			installID, jti, expiresAt, now)
		if e != nil {
			return fmt.Errorf("record jti: %w", e)
		}
		replay = ct.RowsAffected() == 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.RecordTelemetryJTI: %w", err)
	}
	return replay, nil
}

// TelemetryPaused reports the rail's own kill switch (scope global, key
// telemetry; seeded by 0160). A missing row reads as not paused.
func (s *Store) TelemetryPaused(ctx context.Context) (bool, error) {
	var active bool
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT active FROM kill_switches WHERE scope = 'global' AND key = 'telemetry'`).Scan(&active)
		if errors.Is(e, pgx.ErrNoRows) {
			active = false
			return nil
		}
		return e
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.TelemetryPaused: %w", err)
	}
	return active, nil
}

// SetTelemetryTier records the install's consented tier. "usage" is stored as
// "baseline"; "deep" requires the digest of the deep disclosure the client
// showed. Lowering the tier below deep purges the install's deep-only events
// (consent withdrawn ⇒ the data it covered goes).
func (s *Store) SetTelemetryTier(ctx context.Context, installID, tier, deepDigest string) (purged int64, err error) {
	tier = contract.EffectiveTier(tier)
	if !contract.ValidTier(tier) || tier == contract.TierUsage {
		return 0, ErrTelemetryBadTier
	}
	var digest *string
	if tier == contract.TierDeep {
		if !contract.ValidDeepDigest(deepDigest) {
			return 0, ErrTelemetryBadTier
		}
		digest = &deepDigest
	}
	err = s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		ct, e := tx.Exec(ctx,
			`UPDATE telemetry_installs SET tier = $2, deep_digest = $3 WHERE install_id = $1 AND revoked_at IS NULL`,
			installID, tier, digest)
		if e != nil {
			return fmt.Errorf("set tier: %w", e)
		}
		if ct.RowsAffected() == 0 {
			return ErrNotFound
		}
		if tier != contract.TierDeep {
			ct, e = tx.Exec(ctx,
				`DELETE FROM telemetry_events WHERE install_id = $1 AND deep_only`, installID)
			if e != nil {
				return fmt.Errorf("purge deep events: %w", e)
			}
			purged = ct.RowsAffected()
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, err
		}
		return 0, fmt.Errorf("cloudserver/store.SetTelemetryTier: %w", err)
	}
	return purged, nil
}

// TelemetryIngestResult reports what one envelope did.
type TelemetryIngestResult struct {
	BatchUUID string `json:"batch_uuid"`
	Accepted  int    `json:"accepted"`
	Duplicate bool   `json:"duplicate"`
	// LastSeq is the highest event seq in the envelope: the client advances
	// its ack watermark to it on success and on a duplicate alike.
	LastSeq int64 `json:"last_seq"`
}

// IngestTelemetry stores one VALIDATED envelope for installID (the caller has
// run contract.ValidateEnvelope, checked env.InstallID == installID and the
// tier admission). A batch uuid seen before for the same install is an
// idempotent no-op; one owned by another install is refused.
func (s *Store) IngestTelemetry(ctx context.Context, installID string, env *contract.Envelope, now time.Time) (TelemetryIngestResult, error) {
	batch := contract.NormalizeUUID(env.BatchUUID)
	res := TelemetryIngestResult{BatchUUID: batch}
	for i := range env.Events {
		if env.Events[i].Seq > res.LastSeq {
			res.LastSeq = env.Events[i].Seq
		}
	}
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		ct, e := tx.Exec(ctx,
			`INSERT INTO telemetry_batches (batch_uuid, install_id, contract_version, client_version, os, arch, event_count, received_at)
			 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (batch_uuid) DO NOTHING`,
			batch, installID, contract.Version, env.ClientVersion, env.OS, env.Arch, len(env.Events), now)
		if e != nil {
			return fmt.Errorf("insert batch: %w", e)
		}
		if ct.RowsAffected() == 0 {
			// The uuid is taken. Under the install context (F005) another
			// install's batch is invisible, so no row means a foreign batch.
			var owner string
			e := tx.QueryRow(ctx, `SELECT install_id FROM telemetry_batches WHERE batch_uuid = $1::uuid`, batch).Scan(&owner)
			if errors.Is(e, pgx.ErrNoRows) {
				return ErrTelemetryBatchForeign
			}
			if e != nil {
				return fmt.Errorf("lookup batch owner: %w", e)
			}
			if owner != installID {
				return ErrTelemetryBatchForeign
			}
			res.Duplicate = true
			return nil
		}
		for i := range env.Events {
			ev := &env.Events[i]
			fields, e := json.Marshal(ev.Fields)
			if e != nil {
				return fmt.Errorf("encode fields: %w", e)
			}
			ts, e := time.Parse(time.RFC3339Nano, ev.TS)
			if e != nil {
				return fmt.Errorf("event ts: %w", e)
			}
			deepOnly := !contract.TierAllows(contract.TierBaseline, ev.Event) && contract.TierAllows(contract.TierDeep, ev.Event)
			ct, e := tx.Exec(ctx,
				`INSERT INTO telemetry_events (install_id, batch_uuid, seq, event, event_ts, deep_only, fields, received_at)
				 VALUES ($1, $2::uuid, $3, $4, $5, $6, $7::jsonb, $8) ON CONFLICT (install_id, seq) DO NOTHING`,
				installID, batch, ev.Seq, ev.Event, ts.UTC(), deepOnly, string(fields), now)
			if e != nil {
				return fmt.Errorf("insert event: %w", e)
			}
			res.Accepted += int(ct.RowsAffected())
		}
		_, e = tx.Exec(ctx, `UPDATE telemetry_installs SET last_seen_at = $2 WHERE install_id = $1`, installID, now)
		return e
	})
	if err != nil {
		if errors.Is(err, ErrTelemetryBatchForeign) {
			return TelemetryIngestResult{}, err
		}
		return TelemetryIngestResult{}, fmt.Errorf("cloudserver/store.IngestTelemetry: %w", err)
	}
	return res, nil
}

// QuarantineTelemetry records a refused envelope: reason and size, never the
// body. installID is the verified token's install.
func (s *Store) QuarantineTelemetry(ctx context.Context, installID, reason string, bodyBytes int) error {
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		_, e := tx.Exec(ctx,
			`INSERT INTO telemetry_quarantine (install_id, reason, body_bytes) VALUES ($1, $2, $3)`,
			installID, reason, bodyBytes)
		return e
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.QuarantineTelemetry: %w", err)
	}
	return nil
}

// TelemetryEventCount is one row of the self view's per-event summary.
type TelemetryEventCount struct {
	Event string    `json:"event"`
	Count int64     `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// TelemetryEventRow is one stored event in the self view / export.
type TelemetryEventRow struct {
	Event  string          `json:"event"`
	Seq    int64           `json:"seq"`
	TS     time.Time       `json:"ts"`
	Fields json.RawMessage `json:"fields"`
}

// TelemetrySelf is everything the server holds for one install.
type TelemetrySelf struct {
	InstallID  string                `json:"install_id"`
	Tier       string                `json:"tier"`
	CreatedAt  time.Time             `json:"created_at"`
	LastSeenAt time.Time             `json:"last_seen_at"`
	Batches    int64                 `json:"batches"`
	Quarantine int64                 `json:"quarantined"`
	Events     []TelemetryEventCount `json:"events"`
	// Launch splits sessions and tokens by where the session was launched
	// (contract 1.3.0 "launch": in_app = the app's own terminal host; Step
	// 5.9, the giveaway foundation). Events from older clients carry no tag
	// and count as "untagged".
	Launch map[string]TelemetryLaunchUsage `json:"launch"`
	Rows   []TelemetryEventRow             `json:"rows,omitempty"`
}

// TelemetryLaunchUsage is one launch bucket of the self view.
type TelemetryLaunchUsage struct {
	Sessions int64 `json:"sessions"`
	Tokens   int64 `json:"tokens"`
}

// TelemetrySelfView returns the install's own data. full adds every stored
// event (the export), capped at limit rows when limit > 0.
func (s *Store) TelemetrySelfView(ctx context.Context, installID string, full bool, limit int) (TelemetrySelf, error) {
	v := TelemetrySelf{InstallID: installID, Events: []TelemetryEventCount{}}
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		e := tx.QueryRow(ctx,
			`SELECT tier, created_at, last_seen_at,
			        (SELECT count(*) FROM telemetry_batches WHERE install_id = $1),
			        (SELECT count(*) FROM telemetry_quarantine WHERE install_id = $1)
			   FROM telemetry_installs WHERE install_id = $1`,
			installID).Scan(&v.Tier, &v.CreatedAt, &v.LastSeenAt, &v.Batches, &v.Quarantine)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return fmt.Errorf("install: %w", e)
		}
		rows, e := tx.Query(ctx,
			`SELECT event, count(*), min(event_ts), max(event_ts) FROM telemetry_events
			  WHERE install_id = $1 GROUP BY event ORDER BY event`, installID)
		if e != nil {
			return fmt.Errorf("event counts: %w", e)
		}
		for rows.Next() {
			var c TelemetryEventCount
			if e := rows.Scan(&c.Event, &c.Count, &c.First, &c.Last); e != nil {
				rows.Close()
				return fmt.Errorf("scan count: %w", e)
			}
			v.Events = append(v.Events, c)
		}
		rows.Close()
		if e := rows.Err(); e != nil {
			return fmt.Errorf("event counts: %w", e)
		}
		launch, e := telemetryLaunchUsage(ctx, tx, installID)
		if e != nil {
			return e
		}
		v.Launch = launch
		if !full {
			return nil
		}
		q := `SELECT event, seq, event_ts, fields FROM telemetry_events WHERE install_id = $1 ORDER BY seq`
		args := []any{installID}
		if limit > 0 {
			q += ` LIMIT $2`
			args = append(args, limit)
		}
		rows, e = tx.Query(ctx, q, args...)
		if e != nil {
			return fmt.Errorf("event rows: %w", e)
		}
		defer rows.Close()
		for rows.Next() {
			var r TelemetryEventRow
			var fields []byte
			if e := rows.Scan(&r.Event, &r.Seq, &r.TS, &fields); e != nil {
				return fmt.Errorf("scan row: %w", e)
			}
			r.Fields = fields
			v.Rows = append(v.Rows, r)
		}
		return rows.Err()
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TelemetrySelf{}, err
		}
		return TelemetrySelf{}, fmt.Errorf("cloudserver/store.TelemetrySelfView: %w", err)
	}
	return v, nil
}

// TelemetryDeletion reports what DELETE /v1/telemetry/me removed.
type TelemetryDeletion struct {
	Events     int64 `json:"events"`
	Batches    int64 `json:"batches"`
	Quarantine int64 `json:"quarantined"`
	Tokens     int64 `json:"tokens"`
	// ViewTokens counts the install's view tokens (F006). Omitted at zero, so
	// a cloud with the lane off answers DELETE /v1/telemetry/me exactly as
	// before the lane merged.
	ViewTokens int64 `json:"view_tokens,omitempty"`
	Install    int64 `json:"install"`
}

// DeleteTelemetryInstall removes everything the server holds for the install,
// counting each table honestly before the cascade.
func (s *Store) DeleteTelemetryInstall(ctx context.Context, installID string) (TelemetryDeletion, error) {
	var d TelemetryDeletion
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		// Leave the link group first, so a group left empty goes too (F006).
		if e := s.leaveTx(ctx, tx, installID); e != nil {
			return e
		}
		steps := []struct {
			sql string
			n   *int64
		}{
			{`DELETE FROM telemetry_events WHERE install_id = $1`, &d.Events},
			{`DELETE FROM telemetry_batches WHERE install_id = $1`, &d.Batches},
			{`DELETE FROM telemetry_quarantine WHERE install_id = $1`, &d.Quarantine},
			{`DELETE FROM telemetry_tokens WHERE install_id = $1`, &d.Tokens},
			{`DELETE FROM telemetry_view_tokens WHERE install_id = $1`, &d.ViewTokens},
			{`DELETE FROM telemetry_pop_replay WHERE install_id = $1`, nil},
			{`DELETE FROM telemetry_installs WHERE install_id = $1`, &d.Install},
		}
		for _, st := range steps {
			ct, e := tx.Exec(ctx, st.sql, installID)
			if e != nil {
				return fmt.Errorf("delete: %w", e)
			}
			if st.n != nil {
				*st.n = ct.RowsAffected()
			}
		}
		return nil
	})
	if err != nil {
		return TelemetryDeletion{}, fmt.Errorf("cloudserver/store.DeleteTelemetryInstall: %w", err)
	}
	return d, nil
}

// RevokeTelemetryInstall marks the install revoked and revokes its live tokens
// (rotation: the client then discards its device key). History stays until it
// ages out; a later exchange with the same key is refused.
func (s *Store) RevokeTelemetryInstall(ctx context.Context, installID string, now time.Time) error {
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx,
			`UPDATE telemetry_installs SET revoked_at = $2 WHERE install_id = $1 AND revoked_at IS NULL`,
			installID, now); e != nil {
			return fmt.Errorf("revoke install: %w", e)
		}
		// A revoked install leaves its link group (F006).
		if e := s.leaveTx(ctx, tx, installID); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx,
			`UPDATE telemetry_tokens SET revoked_at = $2 WHERE install_id = $1 AND revoked_at IS NULL`,
			installID, now); e != nil {
			return e
		}
		// Its view tokens die with it (telemetry_view_scope also returns
		// nothing for a revoked install's token).
		_, e := tx.Exec(ctx,
			`UPDATE telemetry_view_tokens SET revoked_at = $2 WHERE install_id = $1 AND revoked_at IS NULL`,
			installID, now)
		return e
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.RevokeTelemetryInstall: %w", err)
	}
	return nil
}

// TelemetrySweepResult reports one retention pass.
type TelemetrySweepResult struct {
	Events, DeepEvents, Batches, Quarantine, Tokens, Replay, IdleInstalls int64
	// ViewTokens counts view tokens removed a week after they expired or
	// were revoked; EmptyGroups link groups left with no member (F006).
	ViewTokens, EmptyGroups int64
}

// SweepTelemetry applies the lane's retention: expired tokens (after a day)
// and replay rows, events past 24 months, deep-only events past 90 days,
// emptied batches, quarantine past 30 days, installs that never uploaded
// within a week of creation, view tokens a week after they expired or were
// revoked, and link groups left with no member.
func (s *Store) SweepTelemetry(ctx context.Context, now time.Time) (TelemetrySweepResult, error) {
	var r TelemetrySweepResult
	// Retention is across installs, so it is the definer
	// sbci_sweep_telemetry (F005), whose windows are the Telemetry*Retention
	// constants above; it never sweeps later than the database's clock.
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if e := tx.QueryRow(ctx,
			`SELECT tokens, replay, events, deep_events, batches, quarantine, idle_installs
			   FROM sbci_sweep_telemetry($1)`, now).Scan(
			&r.Tokens, &r.Replay, &r.Events, &r.DeepEvents, &r.Batches, &r.Quarantine, &r.IdleInstalls); e != nil {
			return fmt.Errorf("sweep: %w", e)
		}
		return nil
	})
	if err != nil {
		return TelemetrySweepResult{}, fmt.Errorf("cloudserver/store.SweepTelemetry: %w", err)
	}
	// The link and view-token tables of F006, through their own definer (no
	// context opens rows across installs), in a transaction of their own:
	// F005's retention above never depends on this step (v1.49.2 review
	// S8). A failure here is reported with the counts F005's pass already
	// committed.
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if e := tx.QueryRow(ctx,
			`SELECT view_tokens, empty_groups FROM sbci_sweep_telemetry_links($1)`, now).Scan(
			&r.ViewTokens, &r.EmptyGroups); e != nil {
			return fmt.Errorf("sweep links: %w", e)
		}
		return nil
	})
	if err != nil {
		return r, fmt.Errorf("cloudserver/store.SweepTelemetry: %w", err)
	}
	return r, nil
}

// telemetryLaunchUsage sums the install's sessions (session_start) and tokens
// (token_use in + out) per launch tag.
func telemetryLaunchUsage(ctx context.Context, tx pgx.Tx, installID string) (map[string]TelemetryLaunchUsage, error) {
	out := map[string]TelemetryLaunchUsage{}
	rows, err := tx.Query(ctx, `
		SELECT COALESCE(fields->>'launch', 'untagged'),
		       count(*) FILTER (WHERE event = 'session_start'),
		       `+opsSumWhere(opsTokens(), "event = 'token_use'")+`
		FROM telemetry_events
		WHERE install_id = $1 AND event IN ('session_start', 'token_use')
		GROUP BY 1`, installID)
	if err != nil {
		return nil, fmt.Errorf("launch usage: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tag string
		var u TelemetryLaunchUsage
		if err := rows.Scan(&tag, &u.Sessions, &u.Tokens); err != nil {
			return nil, fmt.Errorf("launch usage: %w", err)
		}
		out[tag] = u
	}
	return out, rows.Err()
}
