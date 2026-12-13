package store

// signup.go owns signup_acceptances and signup_billing_outbox (fork track
// F002, 2026-12-06): what a person accepted when their account was created,
// and the sign-up record still to send to the central billing service.
//
// Both are written in the transaction that creates the account
// (PortalLogin with WithSignup), so an account and its acceptance exist
// together or not at all; an existing account's sign-in writes nothing.
// The outbox row is written only when the caller says the central billing
// client is on (SignupRecord.QueueBilling): with it off no network prefix
// is kept anywhere.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// SignupSignalRetention is how long a queued sign-up record (and the
// network prefix in it) is kept unsent before it is dropped: the 90 days
// the sign-up page and the privacy policy state.
const SignupSignalRetention = 90 * 24 * time.Hour

// ErrSignupAcceptanceRequired: a sign-in would create a new account but
// carried no acceptance of the current documents (RequireSignupAcceptance).
// Nothing was written; the caller sends the person to the sign-up page.
var ErrSignupAcceptanceRequired = errors.New("cloudserver/store: a new account needs the sign-up acceptance")

// SignupAcceptance is one document version accepted at sign-up.
type SignupAcceptance struct {
	Doc     string // terms, dpa, privacy
	Version string
}

// SignupRecord is what a new account records (WithSignup).
type SignupRecord struct {
	Acceptances []SignupAcceptance
	AcceptedAt  time.Time
	// QueueBilling queues the record for the central billing service (only
	// when its client is configured). NetPrefix (an IPv4 /24 or an IPv6
	// /48) and UAFamily (BROWSER/PLATFORM) are the optional signals, both
	// or neither, and are kept only in that queue.
	QueueBilling bool
	NetPrefix    string
	UAFamily     string
}

// WithSignup gives PortalLogin the sign-up record a NEW account records
// (nil: none carried). An existing account's sign-in ignores it.
func WithSignup(rec *SignupRecord) PortalLoginOption {
	return func(c *portalSessionConfig) { c.signup = rec }
}

// RequireSignupAcceptance makes PortalLogin refuse to create an account
// without an acceptance (ErrSignupAcceptanceRequired, nothing written).
func RequireSignupAcceptance() PortalLoginOption {
	return func(c *portalSessionConfig) { c.requireSignup = true }
}

var (
	signupDocs      = map[string]bool{"terms": true, "dpa": true, "privacy": true}
	signupVersionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)
	uaFamilyRe      = regexp.MustCompile(`^(chrome|edge|firefox|safari|opera|samsung|other|cli|unknown)/(desktop|mobile|unknown)$`)
)

// checkSignupRecord validates a record before it reaches a row.
func checkSignupRecord(rec *SignupRecord) error {
	if len(rec.Acceptances) == 0 || len(rec.Acceptances) > 3 {
		return fmt.Errorf("1 to 3 acceptances, got %d", len(rec.Acceptances))
	}
	seen := map[string]bool{}
	for _, a := range rec.Acceptances {
		if !signupDocs[a.Doc] || seen[a.Doc] || !signupVersionRe.MatchString(a.Version) {
			return fmt.Errorf("bad acceptance %q %q", a.Doc, a.Version)
		}
		seen[a.Doc] = true
	}
	if rec.AcceptedAt.IsZero() {
		return errors.New("no acceptance time")
	}
	if (rec.NetPrefix == "") != (rec.UAFamily == "") {
		return errors.New("signals are a network prefix and a browser family together")
	}
	if rec.NetPrefix != "" {
		p, err := netip.ParsePrefix(rec.NetPrefix)
		want := 48
		if err == nil && p.Addr().Is4() {
			want = 24
		}
		if err != nil || p.Bits() != want || p.Masked() != p {
			return fmt.Errorf("network prefix %q is not an IPv4 /24 or an IPv6 /48", rec.NetPrefix)
		}
		if !uaFamilyRe.MatchString(rec.UAFamily) {
			return fmt.Errorf("browser family %q", rec.UAFamily)
		}
	}
	return nil
}

// recordSignupTx writes a new account's sign-up record (tenant context is
// set by resolveOrCreateAccountTx).
func recordSignupTx(ctx context.Context, tx pgx.Tx, accountID string, rec *SignupRecord, require bool, now time.Time) error {
	if rec == nil || len(rec.Acceptances) == 0 {
		if require {
			return ErrSignupAcceptanceRequired
		}
		return nil
	}
	if err := checkSignupRecord(rec); err != nil {
		return fmt.Errorf("sign-up record: %w", err)
	}
	for _, a := range rec.Acceptances {
		if _, err := tx.Exec(ctx,
			`INSERT INTO signup_acceptances (account_id, doc, version, accepted_at, recorded_at)
			 VALUES ($1::uuid, $2, $3, $4, $5)`,
			accountID, a.Doc, a.Version, rec.AcceptedAt.UTC(), now.UTC()); err != nil {
			return fmt.Errorf("record acceptance: %w", err)
		}
	}
	if !rec.QueueBilling {
		return nil
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO signup_billing_outbox (account_id, net_prefix, ua_family, created_at)
		 VALUES ($1::uuid, nullif($2, '')::cidr, nullif($3, ''), $4)`,
		accountID, rec.NetPrefix, rec.UAFamily, now.UTC()); err != nil {
		return fmt.Errorf("queue sign-up record: %w", err)
	}
	return nil
}

// SignupAcceptanceRow is one recorded acceptance.
type SignupAcceptanceRow struct {
	Doc        string
	Version    string
	AcceptedAt time.Time
	RecordedAt time.Time
}

// SignupAcceptances lists the account's recorded acceptances (none for an
// account created before F002 or without one).
func (s *Store) SignupAcceptances(ctx context.Context, accountID string) ([]SignupAcceptanceRow, error) {
	var out []SignupAcceptanceRow
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT doc, version, accepted_at, recorded_at FROM signup_acceptances
			  WHERE account_id = $1::uuid ORDER BY doc`, accountID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r SignupAcceptanceRow
			if err := rows.Scan(&r.Doc, &r.Version, &r.AcceptedAt, &r.RecordedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.SignupAcceptances: %w", err)
	}
	return out, nil
}

// PendingSignup is a queued sign-up record, ready to send.
type PendingSignup struct {
	Acceptances []SignupAcceptanceRow
	NetPrefix   string // "" when no signals were queued
	UAFamily    string
	CreatedAt   time.Time
}

// PendingSignupRecord returns the account's queued sign-up record, or
// ok=false when there is none. A record older than SignupSignalRetention
// is deleted instead (never sent after the window the person was told).
func (s *Store) PendingSignupRecord(ctx context.Context, accountID string, now time.Time) (PendingSignup, bool, error) {
	var out PendingSignup
	found := false
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`DELETE FROM signup_billing_outbox WHERE account_id = $1::uuid AND created_at < $2`,
			accountID, now.Add(-SignupSignalRetention)); err != nil {
			return fmt.Errorf("drop expired: %w", err)
		}
		var prefix, ua *string
		err := tx.QueryRow(ctx,
			`SELECT net_prefix::text, ua_family, created_at FROM signup_billing_outbox WHERE account_id = $1::uuid`,
			accountID).Scan(&prefix, &ua, &out.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.NetPrefix, out.UAFamily = derefString(prefix), derefString(ua)
		found = true
		return nil
	})
	if err != nil {
		return PendingSignup{}, false, fmt.Errorf("cloudserver/store.PendingSignupRecord: %w", err)
	}
	if !found {
		return PendingSignup{}, false, nil
	}
	acc, err := s.SignupAcceptances(ctx, accountID)
	if err != nil {
		return PendingSignup{}, false, err
	}
	out.Acceptances = acc
	return out, true, nil
}

// SweepExpiredSignupRecords deletes every queued sign-up record older than
// SignupSignalRetention, across accounts (cloud migration 0171,
// sbci_sweep_signup_outbox; fork review CLD-4). PendingSignupRecord drops an
// account's own expired record at its next sign-in; this pass covers the
// accounts that never sign in again, so no network prefix outlives the 90
// days the sign-up page names. The window is the SQL function's, and it
// never ages a row out on a time later than the database's clock. Returns
// how many records it deleted (a count only).
func (s *Store) SweepExpiredSignupRecords(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var n int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT sbci_sweep_signup_outbox($1)`, now).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.SweepExpiredSignupRecords: %w", err)
	}
	return n, nil
}

// ClearSignupRecord deletes the account's queued sign-up record (sent, or
// refused for good).
func (s *Store) ClearSignupRecord(ctx context.Context, accountID string) error {
	err := s.WithAccount(ctx, accountID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM signup_billing_outbox WHERE account_id = $1::uuid`, accountID)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.ClearSignupRecord: %w", err)
	}
	return nil
}
