// telemetry_view.go — view tokens (fork step F006, ported from
// observer_reporter 0008): a person's read-only,
// expiring, revocable key to their own telemetry in a browser. An install
// mints one over the device lane; the browser shows it as a bearer token to
// /v1/me/telemetry/*. What a token may read is decided in SQL by
// telemetry_view_scope (see telemetry_user.go); this file only makes, lists,
// checks and revokes tokens.
//
// Only the install that made a token lists or revokes its tokens (the device
// lane, under its own install context). A bearer never runs under an
// install context: its lookup, its last-use stamp and its sign-out are the
// definers sbci_telemetry_view_token, sbci_touch_telemetry_view_token and
// sbci_revoke_telemetry_view_token, keyed by the hash of the token it
// presented, and it sees no other token.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ViewTokenPrefix starts every view token.
const ViewTokenPrefix = "sbv-"

// View token lifetimes and the per-install cap.
const (
	ViewTokenDefaultTTL = 24 * time.Hour
	ViewTokenMinTTL     = 5 * time.Minute
	ViewTokenMaxTTL     = 30 * 24 * time.Hour
	ViewTokenMaxLive    = 10
	// ViewTokenIDLen is the length of a token's id: the first hex of its
	// hash, shown in lists and used to revoke it (never the token).
	ViewTokenIDLen = 12
	// viewTokenKeep is how long a revoked or expired token row stays listed.
	viewTokenKeep = 7 * 24 * time.Hour
)

// View token scopes.
const (
	ViewScopeInstall = "install"
	ViewScopeGroup   = "group"
)

var (
	// ErrViewTokenInvalid: unknown, malformed, revoked or expired token, or
	// its install was revoked.
	ErrViewTokenInvalid = errors.New("cloudserver/store: view token invalid, revoked or expired")
	// ErrViewTokenLimit: the install already holds ViewTokenMaxLive live tokens.
	ErrViewTokenLimit = errors.New("cloudserver/store: too many live view tokens")
	// ErrViewTokenNotFound: no token with that id belongs to the install.
	ErrViewTokenNotFound = errors.New("cloudserver/store: no such view token")
	// ErrViewTokenRequest: a bad scope or lifetime.
	ErrViewTokenRequest = errors.New("cloudserver/store: bad view token request")
	// ErrViewTokenSibling: a view token tried to revoke a token other than
	// itself (only the install that made them may).
	ErrViewTokenSibling = errors.New("cloudserver/store: a view token can revoke only itself")
)

// NewViewToken returns a fresh token: 52 Crockford base32 characters (256
// random bits after the 4 bits of padding are dropped) after the prefix.
func NewViewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("cloudserver/store.NewViewToken: %w", err)
	}
	var sb strings.Builder
	sb.WriteString(ViewTokenPrefix)
	var acc uint32
	bits := 0
	for _, c := range b {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			sb.WriteByte(linkAlphabet[(acc>>uint(bits))&31])
		}
	}
	if bits > 0 {
		sb.WriteByte(linkAlphabet[(acc<<uint(5-bits))&31])
	}
	return sb.String(), nil
}

// NormalizeViewToken trims a pasted token and reports whether it has the
// token's shape (prefix + 52 alphabet characters, any case).
func NormalizeViewToken(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) != len(ViewTokenPrefix)+52 || !strings.EqualFold(s[:len(ViewTokenPrefix)], ViewTokenPrefix) {
		return "", false
	}
	body := strings.ToUpper(s[len(ViewTokenPrefix):])
	for i := 0; i < len(body); i++ {
		if strings.IndexByte(linkAlphabet, body[i]) < 0 {
			return "", false
		}
	}
	return ViewTokenPrefix + body, true
}

// HashViewToken is the stored form of a normalized token.
func HashViewToken(token string) string {
	sum := sha256.Sum256([]byte("sbo-view.v1\n" + token))
	return hex.EncodeToString(sum[:])
}

// ViewTokenID is a token's public id (the first ViewTokenIDLen hex of its hash).
func ViewTokenID(token string) string { return HashViewToken(token)[:ViewTokenIDLen] }

// ViewTokenInfo is a token as lists show it (never the token itself).
type ViewTokenInfo struct {
	ID         string     `json:"id"`
	Install    string     `json:"install_id"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Status     string     `json:"status"` // live | expired | revoked
	Current    bool       `json:"current,omitempty"`
}

// MintViewToken makes a token for installID. scope is "install" or "group";
// ttl 0 means ViewTokenDefaultTTL. A group token keeps the group the install
// is in now (none: it shows the install alone); telemetry_view_scope shows
// it that group's members who had joined by now, while the install stays
// one of them. Returns the RAW token (only its hash is kept) and its row.
func (s *Store) MintViewToken(ctx context.Context, installID, scope string, ttl time.Duration, now time.Time) (string, ViewTokenInfo, error) {
	if scope == "" {
		scope = ViewScopeInstall
	}
	if scope != ViewScopeInstall && scope != ViewScopeGroup {
		return "", ViewTokenInfo{}, fmt.Errorf("%w: scope must be install or group", ErrViewTokenRequest)
	}
	if ttl == 0 {
		ttl = ViewTokenDefaultTTL
	}
	if ttl < ViewTokenMinTTL || ttl > ViewTokenMaxTTL {
		return "", ViewTokenInfo{}, fmt.Errorf("%w: lifetime must be between 5 minutes and 30 days", ErrViewTokenRequest)
	}
	tok, err := NewViewToken()
	if err != nil {
		return "", ViewTokenInfo{}, err
	}
	info := ViewTokenInfo{
		ID: ViewTokenID(tok), Install: installID, Scope: scope, CreatedAt: now.UTC(),
		ExpiresAt: now.Add(ttl).UTC(), Status: "live",
	}
	err = s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		// Serialize mints per install so the cap holds under concurrency.
		if _, e := tx.Exec(ctx, `SELECT 1 FROM telemetry_installs WHERE install_id = $1 FOR UPDATE`, installID); e != nil {
			return fmt.Errorf("lock install: %w", e)
		}
		if _, e := tx.Exec(ctx,
			`DELETE FROM telemetry_view_tokens WHERE install_id = $1
			    AND (expires_at < $2 OR revoked_at < $2)`, installID, now.Add(-viewTokenKeep)); e != nil {
			return fmt.Errorf("prune: %w", e)
		}
		var live int
		if e := tx.QueryRow(ctx,
			`SELECT count(*) FROM telemetry_view_tokens WHERE install_id = $1 AND revoked_at IS NULL AND expires_at > $2`,
			installID, now).Scan(&live); e != nil {
			return fmt.Errorf("count: %w", e)
		}
		if live >= ViewTokenMaxLive {
			return ErrViewTokenLimit
		}
		var gid string
		if scope == ViewScopeGroup {
			g, e := linkGroupOf(ctx, tx, false)
			if e != nil {
				return e
			}
			gid = g
		}
		_, e := tx.Exec(ctx,
			`INSERT INTO telemetry_view_tokens (token_hash, install_id, scope, group_id, created_at, expires_at)
			 VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, $6)`,
			HashViewToken(tok), installID, scope, gid, info.CreatedAt, info.ExpiresAt)
		return e
	})
	if err != nil {
		if errors.Is(err, ErrViewTokenLimit) {
			return "", ViewTokenInfo{}, err
		}
		return "", ViewTokenInfo{}, fmt.Errorf("cloudserver/store.MintViewToken: %w", err)
	}
	return tok, info, nil
}

func viewStatus(t *ViewTokenInfo, now time.Time) {
	switch {
	case t.RevokedAt != nil:
		t.Status = "revoked"
	case !now.Before(t.ExpiresAt):
		t.Status = "expired"
	default:
		t.Status = "live"
	}
}

// ListViewTokens lists the tokens installID minted (live first, then the
// recently expired or revoked), newest first.
func (s *Store) ListViewTokens(ctx context.Context, installID string, now time.Time) ([]ViewTokenInfo, error) {
	out := []ViewTokenInfo{}
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT left(token_hash, `+fmt.Sprint(ViewTokenIDLen)+`), install_id, scope, created_at, expires_at, revoked_at, last_used_at
			  FROM telemetry_view_tokens WHERE install_id = $1
			 ORDER BY (revoked_at IS NULL AND expires_at > $2) DESC, created_at DESC`, installID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t ViewTokenInfo
			if err := rows.Scan(&t.ID, &t.Install, &t.Scope, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt); err != nil {
				return err
			}
			viewStatus(&t, now)
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.ListViewTokens: %w", err)
	}
	return out, nil
}

// RevokeViewTokens revokes installID's token with id (every live one when
// id is ""). Returns how many were revoked; ErrViewTokenNotFound when id
// names none of the install's tokens.
func (s *Store) RevokeViewTokens(ctx context.Context, installID, id string, now time.Time) (int64, error) {
	if id != "" && (len(id) != ViewTokenIDLen || strings.Trim(id, "0123456789abcdef") != "") {
		return 0, ErrViewTokenNotFound
	}
	var n int64
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		if id != "" {
			var exists bool
			if e := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM telemetry_view_tokens WHERE install_id = $1 AND left(token_hash, $2) = $3)`,
				installID, ViewTokenIDLen, id).Scan(&exists); e != nil {
				return e
			}
			if !exists {
				return ErrViewTokenNotFound
			}
		}
		ct, e := tx.Exec(ctx,
			`UPDATE telemetry_view_tokens SET revoked_at = $2
			  WHERE install_id = $1 AND revoked_at IS NULL AND ($3 = '' OR left(token_hash, $4) = $3)`,
			installID, now, id, ViewTokenIDLen)
		if e != nil {
			return e
		}
		n = ct.RowsAffected()
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrViewTokenNotFound) {
			return 0, err
		}
		return 0, fmt.Errorf("cloudserver/store.RevokeViewTokens: %w", err)
	}
	return n, nil
}

// ViewScope is a checked view token at one instant: the only thing the
// user-facing queries (telemetry_user.go) accept. Its hash and time are
// unexported, so nothing outside this package can make one but
// AuthViewToken; the queries pass both to telemetry_view_scope in SQL.
type ViewScope struct {
	hash      string
	at        time.Time
	createdAt time.Time
	lastUsed  *time.Time
	TokenID   string    `json:"token_id"`
	Install   string    `json:"install_id"` // the install that minted the token
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuthViewToken checks a raw token at now and returns its scope.
// ErrViewTokenInvalid for anything but a live token of a live install.
func (s *Store) AuthViewToken(ctx context.Context, raw string, now time.Time) (ViewScope, error) {
	tok, ok := NormalizeViewToken(raw)
	if !ok {
		return ViewScope{}, ErrViewTokenInvalid
	}
	h := HashViewToken(tok)
	sc := ViewScope{hash: h, at: now, TokenID: h[:ViewTokenIDLen]}
	// The bearer names no install until its token's row does, and it never
	// takes that install's context: the lookup and the last-use stamp are
	// definers keyed by the hash (F006).
	err := s.telemetryTx(ctx, "AuthViewToken", func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT install_id, scope, created_at, expires_at, last_used_at FROM sbci_telemetry_view_token($1, $2)`,
			h, now).Scan(&sc.Install, &sc.Scope, &sc.createdAt, &sc.ExpiresAt, &sc.lastUsed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrViewTokenInvalid
		}
		if err != nil {
			return err
		}
		// last_used_at is written at most once a minute per token (the
		// definer applies the same rule).
		if sc.lastUsed == nil || now.Sub(*sc.lastUsed) > time.Minute {
			if _, err := tx.Exec(ctx, `SELECT sbci_touch_telemetry_view_token($1, $2)`, h, now); err != nil {
				return fmt.Errorf("last used: %w", err)
			}
		}
		return nil
	})
	if errors.Is(err, ErrViewTokenInvalid) {
		return ViewScope{}, ErrViewTokenInvalid
	}
	if err != nil {
		return ViewScope{}, fmt.Errorf("cloudserver/store.AuthViewToken: %w", err)
	}
	return sc, nil
}

// ListViewTokensFor is the web page's Tokens tab: the bearer's own token
// only. The install that made it lists its others on the machine itself.
func (s *Store) ListViewTokensFor(_ context.Context, sc ViewScope) ([]ViewTokenInfo, error) {
	if sc.hash == "" {
		return nil, errUnscoped
	}
	t := ViewTokenInfo{
		ID: sc.TokenID, Install: sc.Install, Scope: sc.Scope, CreatedAt: sc.createdAt.UTC(),
		ExpiresAt: sc.ExpiresAt.UTC(), LastUsedAt: sc.lastUsed, Current: true,
	}
	viewStatus(&t, sc.at)
	return []ViewTokenInfo{t}, nil
}

// RevokeViewTokenFor revokes the bearer's own token (id "" or its own id:
// Sign out), through the definer keyed by its hash. Any other id is
// ErrViewTokenSibling: only the install that made a token may revoke it.
func (s *Store) RevokeViewTokenFor(ctx context.Context, sc ViewScope, id string) error {
	if sc.hash == "" {
		return errUnscoped
	}
	if id != "" && id != sc.TokenID {
		return ErrViewTokenSibling
	}
	err := s.telemetryTx(ctx, "RevokeViewTokenFor", func(ctx context.Context, tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT sbci_revoke_telemetry_view_token($1, $2)`, sc.hash, sc.at).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrViewTokenNotFound
		}
		return nil
	})
	if errors.Is(err, ErrViewTokenNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("cloudserver/store.RevokeViewTokenFor: %w", err)
	}
	return nil
}
