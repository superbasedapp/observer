package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// signup_test.go: the sign-up record (signup.go, fork F002) at the store.

func signupRec(queue bool, prefix, ua string) *store.SignupRecord {
	return &store.SignupRecord{
		Acceptances:  []store.SignupAcceptance{{Doc: "terms", Version: "2026-12-03"}, {Doc: "privacy", Version: "4"}},
		AcceptedAt:   time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		QueueBilling: queue, NetPrefix: prefix, UAFamily: ua,
	}
}

func TestSignupRecordedOnlyForANewAccount(t *testing.T) {
	s, pool := newStore(t)
	ctx := context.Background()
	now := time.Now()

	// A new account without an acceptance is refused and nothing is left.
	if _, err := s.PortalLogin(ctx, "workos", "sub_refused", time.Hour, now, store.RequireSignupAcceptance()); !errors.Is(err, store.ErrSignupAcceptanceRequired) {
		t.Fatalf("no acceptance: %v", err)
	}
	if _, err := s.AccountForIdentity(ctx, "workos", "sub_refused"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the refused sign-in left an account: %v", err)
	}

	// Flag off: acceptances only, nothing queued.
	a, err := s.PortalLogin(ctx, "workos", "sub_off", time.Hour, now, store.WithSignup(signupRec(false, "", "")), store.RequireSignupAcceptance())
	if err != nil || !a.Created {
		t.Fatalf("sign-up: %+v %v", a, err)
	}
	rows, err := s.SignupAcceptances(ctx, a.AccountID)
	if err != nil || len(rows) != 2 || !rows[0].AcceptedAt.Equal(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("acceptances %+v %v", rows, err)
	}
	if _, ok, _ := s.PendingSignupRecord(ctx, a.AccountID, now); ok {
		t.Fatal("queued with the flag off")
	}

	// The same identity again (an existing account): nothing more, and no
	// acceptance needed.
	again, err := s.PortalLogin(ctx, "workos", "sub_off", time.Hour, now, store.RequireSignupAcceptance())
	if err != nil || again.Created || again.AccountID != a.AccountID {
		t.Fatalf("existing sign-in: %+v %v", again, err)
	}

	// Flag on: queued with the prefix; a finer prefix never reaches a row.
	if _, err := s.PortalLogin(ctx, "workos", "sub_fine", time.Hour, now, store.WithSignup(signupRec(true, "203.0.113.7/32", "chrome/desktop"))); err == nil {
		t.Fatal("a /32 was accepted")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO signup_billing_outbox (account_id, net_prefix, ua_family) VALUES ($1::uuid, '203.0.113.7/32', 'chrome/desktop')`, a.AccountID); err == nil {
		t.Fatal("the table took a /32")
	}
	on, err := s.PortalLogin(ctx, "workos", "sub_on", time.Hour, now, store.WithSignup(signupRec(true, "2001:db8:1::/48", "safari/mobile")))
	if err != nil {
		t.Fatal(err)
	}
	rec, ok, err := s.PendingSignupRecord(ctx, on.AccountID, now)
	if err != nil || !ok || rec.NetPrefix != "2001:db8:1::/48" || rec.UAFamily != "safari/mobile" || len(rec.Acceptances) != 2 {
		t.Fatalf("pending %+v %v %v", rec, ok, err)
	}
	// After 90 days unsent it is dropped, never sent.
	if _, ok, _ := s.PendingSignupRecord(ctx, on.AccountID, now.Add(store.SignupSignalRetention+time.Hour)); ok {
		t.Fatal("a 90-day-old record is still pending")
	}

	// Deletion purges the queue and keeps the acceptance.
	del, err := s.PortalLogin(ctx, "workos", "sub_del", time.Hour, now, store.WithSignup(signupRec(true, "198.51.100.0/24", "firefox/desktop")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDeletionRequest(ctx, del.AccountID, now); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if n := countRows(t, pool, "signup_billing_outbox", del.AccountID); n != 0 {
		t.Errorf("outbox kept %d row(s) after deletion", n)
	}
	if n := countRows(t, pool, "signup_acceptances", del.AccountID); n != 2 {
		t.Errorf("acceptances after deletion = %d, want 2 (retained)", n)
	}
}

// TestSweepExpiredSignupRecords pins fork review CLD-4: the hourly pass
// deletes every queued sign-up record past 90 days across accounts, also
// for an account that never signs in again, and keeps the younger ones. A
// later "now" than the database's clock does not age a record out early.
func TestSweepExpiredSignupRecords(t *testing.T) {
	s, pool := newStore(t)
	ctx := context.Background()
	now := time.Now()
	queue := func(sub, prefix string, age time.Duration) string {
		t.Helper()
		a, err := s.PortalLogin(ctx, "workos", sub, time.Hour, now, store.WithSignup(signupRec(true, prefix, "chrome/desktop")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE signup_billing_outbox SET created_at = now() - $2::interval WHERE account_id = $1::uuid`,
			a.AccountID, age.String()); err != nil {
			t.Fatal(err)
		}
		return a.AccountID
	}
	old := queue("sub_sweep_old", "198.51.100.0/24", store.SignupSignalRetention+time.Hour)
	young := queue("sub_sweep_young", "203.0.113.0/24", store.SignupSignalRetention-time.Hour)

	// A "now" a year ahead is clamped to the database's clock.
	n, err := s.SweepExpiredSignupRecords(ctx, now.Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("swept %d, want 1 (only the record past 90 days)", n)
	}
	if c := countRows(t, pool, "signup_billing_outbox", old); c != 0 {
		t.Errorf("the 90-day-old record is still queued (%d)", c)
	}
	if c := countRows(t, pool, "signup_billing_outbox", young); c != 1 {
		t.Errorf("the younger record = %d, want 1", c)
	}
	// The acceptances are a legal record and stay.
	if c := countRows(t, pool, "signup_acceptances", old); c != 2 {
		t.Errorf("acceptances after the sweep = %d, want 2", c)
	}
	if n, err := s.SweepExpiredSignupRecords(ctx, now); err != nil || n != 0 {
		t.Fatalf("second pass: %d %v, want 0", n, err)
	}
}
