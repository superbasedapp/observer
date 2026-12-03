package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/connectflow"
)

// renew.go is the SQL half of a browser-connected machine's sign-in renewal
// (POST /v1/auth/renew; RELAY-LT-1, docs/security.md CLOUD-RENEW-1). The API
// has already resolved the presented token (IntrospectToken, which answers an
// expired or revoked token too) and verified the device key's proof bound to
// it; this reads the token's, device's and account's state in ONE tenant
// transaction, lets connectflow.RenewDecision decide, and on a grant consumes
// the presented token and mints its successor in that same transaction, so
// two renewals of one token cannot both pass the check and a renewal can
// never outlive a revocation that committed first.

// RenewInput is one renewal of the presented token TokenID.
type RenewInput struct {
	AccountID string
	TokenID   string
	DeviceID  string
	// TokenTTL is the fresh token's lifetime (the exchange's own TTL).
	TokenTTL time.Duration
	// IdleLimit is the operator's idle limit (connectflow.DefaultRenewIdle
	// when zero).
	IdleLimit time.Duration
	Now       time.Time
}

// RenewResult is the renewal's outcome: the verdict, and the fresh token
// when the verdict grants one.
type RenewResult struct {
	Verdict connectflow.RenewVerdict
	Token   *ExchangeResult
}

// RenewDeviceToken decides and, when granted, performs a renewal. A token id
// the account does not hold is ErrNotFound.
func (s *Store) RenewDeviceToken(ctx context.Context, in RenewInput) (RenewResult, error) {
	now := nowOr(in.Now)
	ttl := in.TokenTTL
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	rawToken, err := randToken()
	if err != nil {
		return RenewResult{}, fmt.Errorf("cloudserver/store.RenewDeviceToken: rand token: %w", err)
	}
	var out RenewResult
	err = s.WithAccount(ctx, in.AccountID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			f         connectflow.RenewFacts
			thumb     string
			deviceID  string
			successor *string
		)
		e := tx.QueryRow(ctx,
			`SELECT t.renewable OR EXISTS (SELECT 1 FROM connect_requests cr WHERE cr.delivered_token = t.id),
			        t.revoked_at, t.renewed_at, t.renewed_to::text, t.expires_at, t.device_id::text,
			        d.revoked_at IS NOT NULL, d.thumbprint, a.status
			   FROM api_tokens t
			   JOIN device_registrations d ON d.account_id = t.account_id AND d.id = t.device_id
			   JOIN accounts a ON a.account_id = t.account_id
			  WHERE t.account_id = $1::uuid AND t.id = $2::uuid
			  FOR UPDATE OF t`,
			in.AccountID, in.TokenID).Scan(
			&f.Renewable, &f.RevokedAt, &f.RenewedAt, &successor, &f.ExpiresAt, &deviceID,
			&f.DeviceRevoked, &thumb, &f.AccountStatus)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return fmt.Errorf("read token: %w", e)
		}
		if in.DeviceID != "" && deviceID != in.DeviceID {
			// The introspected principal and the locked row disagree: never
			// renew across devices.
			return ErrNotFound
		}
		if successor != nil {
			// The successor's state, locked too: a repeat supersedes it in
			// this transaction, so a concurrent renewal of the successor
			// waits for this one.
			var renewed, revoked bool
			e := tx.QueryRow(ctx,
				`SELECT renewed_at IS NOT NULL, revoked_at IS NOT NULL
				   FROM api_tokens WHERE account_id = $1::uuid AND id = $2::uuid
				  FOR UPDATE`,
				in.AccountID, *successor).Scan(&renewed, &revoked)
			switch {
			case errors.Is(e, pgx.ErrNoRows):
				// A successor that no longer exists (deleted) ends the chain.
				f.Successor = connectflow.SuccessorRevoked
			case e != nil:
				return fmt.Errorf("read successor: %w", e)
			case renewed:
				f.Successor = connectflow.SuccessorRenewed
			case revoked:
				f.Successor = connectflow.SuccessorRevoked
			default:
				f.Successor = connectflow.SuccessorLive
			}
		}
		f.IdleLimit, f.Now = in.IdleLimit, now
		out.Verdict = connectflow.RenewDecision(f)
		if !out.Verdict.Grants() {
			return nil
		}
		var (
			expiresAt time.Time
			newID     string
		)
		if e := tx.QueryRow(ctx,
			`INSERT INTO api_tokens (account_id, device_id, token_hash, expires_at, renewable)
			 VALUES ($1::uuid, $2::uuid, $3, $4, true) RETURNING id::text, expires_at`,
			in.AccountID, deviceID, hashSecret(rawToken), now.Add(ttl)).Scan(&newID, &expiresAt); e != nil {
			return fmt.Errorf("mint token: %w", e)
		}
		if out.Verdict == connectflow.RenewRepeat && successor != nil {
			// The chain keeps ONE live token: the previous successor is
			// superseded (revoked, marked renewed and pointed at the new
			// one), so a holder of it is told "already renewed", never
			// handed a second live chain.
			if _, e := tx.Exec(ctx,
				`UPDATE api_tokens
				    SET renewed_at = COALESCE(renewed_at, $3),
				        revoked_at = COALESCE(revoked_at, $3),
				        renewed_to = $4::uuid
				  WHERE account_id = $1::uuid AND id = $2::uuid`,
				in.AccountID, *successor, now, newID); e != nil {
				return fmt.Errorf("supersede successor: %w", e)
			}
		}
		// Consume the presented token: revoked (if it still lived), marked
		// renewed (keeping the first renewal's time, so the grace is measured
		// from it) and pointed at its successor.
		if _, e := tx.Exec(ctx,
			`UPDATE api_tokens
			    SET renewed_at = COALESCE(renewed_at, $3),
			        revoked_at = COALESCE(revoked_at, $3),
			        renewed_to = $4::uuid
			  WHERE account_id = $1::uuid AND id = $2::uuid`,
			in.AccountID, in.TokenID, now, newID); e != nil {
			return fmt.Errorf("consume token: %w", e)
		}
		out.Token = &ExchangeResult{
			AccountID:  in.AccountID,
			DeviceID:   deviceID,
			Thumbprint: thumb,
			Token:      rawToken,
			ExpiresAt:  expiresAt,
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return RenewResult{}, ErrNotFound
	}
	if err != nil {
		return RenewResult{}, fmt.Errorf("cloudserver/store.RenewDeviceToken: %w", err)
	}
	return out, nil
}
