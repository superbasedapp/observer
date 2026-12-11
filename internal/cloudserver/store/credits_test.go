package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// TestCreditLedgerIsIdempotentAndAppendOnly: a source ref lands once and
// the ledger refuses UPDATE and DELETE (CREDITS-2).
func TestCreditLedgerIsIdempotentAndAppendOnly(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	w, created, err := st.CreditEnsureRef(ctx, "node:sb", "org_a", now)
	if err != nil || !created || !strings.HasPrefix(w.WalletID, "acc_") || w.CapCents != credits.DefaultCapCents {
		t.Fatalf("CreditEnsureRef = %+v %v %v", w, created, err)
	}
	if again, created, err := st.CreditEnsureRef(ctx, "node:sb", "org_a", now); err != nil || created || again.WalletID != w.WalletID {
		t.Fatalf("second CreditEnsureRef = %+v %v %v", again, created, err)
	}
	e := store.CreditEntry{Kind: credits.KindGrant, Cents: 1000, SourceRef: credits.GrantRef("starter", w.WalletID), CreatedAt: now}
	for i, want := range []bool{true, false} {
		if added, err := st.CreditAdd(ctx, w.WalletID, e); err != nil || added != want {
			t.Fatalf("CreditAdd #%d = %v %v", i, added, err)
		}
	}
	if s, err := st.CreditSums(ctx, w.WalletID); err != nil || s.BalanceCents != 1000 || s.GrantCents != 1000 {
		t.Fatalf("CreditSums = %+v %v", s, err)
	}
	err = st.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE credit_ledger SET cents = 5 WHERE wallet_id = $1`, w.WalletID)
		return err
	})
	// The roles hold no UPDATE grant, and the trigger refuses the owner.
	if err == nil || !(strings.Contains(err.Error(), "append-only") || strings.Contains(err.Error(), "permission denied")) {
		t.Fatalf("UPDATE of the ledger = %v, want a refusal", err)
	}
}

// TestCreditCloseMonthSplitsCreditThenCard: a month is rated once, paid by
// credit first, billed past it with a card, forgiven without one.
func TestCreditCloseMonthSplitsCreditThenCard(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	w, _, err := st.CreditEnsureRef(ctx, "node:sb", "org_a", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreditAdd(ctx, w.WalletID, store.CreditEntry{Kind: credits.KindGrant, Cents: 100, SourceRef: "grant:t", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// 90,000 vCPU-seconds at $0.04/h = 100 cents; 50,000 commands at $0.03 = 150 cents.
	recs := []store.CreditUsageRecord{{Org: "org_a", WindowStart: time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC), Minutes: 5, VCPUSeconds: 90000}}
	if out, ref, expect, err := st.CreditUsageBatch(ctx, "node:sb", 1, strings.Repeat("a", 64), recs, now); err != nil || out != credits.SeqAccept || ref != nil || expect != 2 {
		t.Fatalf("CreditUsageBatch = %v %v %d %v", out, ref, expect, err)
	}
	in := store.CreditCloseInput{
		Client: "node:sb", Org: "org_a", Period: "2026-10", ExtraCommands: 50000, CommandFeePer1000: 0.03,
		Rates: credits.ManagedRates, Provider: "simulated",
	}
	inv, already, err := st.CreditCloseMonth(ctx, in, now)
	if err != nil || already {
		t.Fatalf("CreditCloseMonth = %+v %v %v", inv, already, err)
	}
	if inv.UsageCents != 250 || inv.CreditAppliedCents != 100 || inv.BilledCents != 0 || inv.ForgivenCents != 150 || inv.Status != "paid" {
		t.Fatalf("no-card close = %+v", inv)
	}
	if again, already, err := st.CreditCloseMonth(ctx, in, now); err != nil || !already || again.InvoiceID != inv.InvoiceID {
		t.Fatalf("second close = %+v %v %v", again, already, err)
	}
	// The forgiven part is written off: the balance is zero, not a debt.
	if s, err := st.CreditSums(ctx, w.WalletID); err != nil || s.BalanceCents != 0 {
		t.Fatalf("balance after a no-card close = %+v %v", s, err)
	}
	// With a card, the next month past the credit is billed.
	if err := st.CreditSaveCard(ctx, store.CreditCard{WalletID: w.WalletID, Provider: "simulated", Chargeable: true, SavedAt: now}); err != nil {
		t.Fatal(err)
	}
	in.Period, in.ExtraCommands = "2026-11", 10000
	inv, _, err = st.CreditCloseMonth(ctx, in, now)
	if err != nil || inv.UsageCents != 30 || inv.BilledCents != 30 || inv.Status != "open" {
		t.Fatalf("card close = %+v %v", inv, err)
	}
	ch, existing, err := st.CreditOpenCharge(ctx, store.CreditCharge{WalletID: w.WalletID, Kind: "monthly", Ref: "2026-11", Cents: 30, Provider: "simulated", CreatedAt: now})
	if err != nil || existing {
		t.Fatalf("CreditOpenCharge = %+v %v %v", ch, existing, err)
	}
	if _, existing, err := st.CreditOpenCharge(ctx, store.CreditCharge{WalletID: w.WalletID, Kind: "monthly", Ref: "2026-11", Cents: 30, Provider: "simulated", CreatedAt: now}); err != nil || !existing {
		t.Fatalf("second CreditOpenCharge: existing %v %v", existing, err)
	}
	if p, err := st.CreditOwedChargeCents(ctx, w.WalletID); err != nil || p != 30 {
		t.Fatalf("pending = %d %v", p, err)
	}
	if _, changed, err := st.CreditSettleCharge(ctx, ch.ChargeID, "paid", "txn_1", now); err != nil || !changed {
		t.Fatalf("settle = %v %v", changed, err)
	}
	// Paid is terminal: a later failure, or the same payment again, moves
	// nothing and adds no second row.
	for _, st2 := range []string{"failed", "paid"} {
		if c, changed, err := st.CreditSettleCharge(ctx, ch.ChargeID, st2, "txn_2", now); err != nil || changed || c.Status != "paid" || c.ProviderRef != "txn_1" {
			t.Fatalf("settle %s after paid = %+v %v %v", st2, c, changed, err)
		}
	}
	if s, err := st.CreditSums(ctx, w.WalletID); err != nil || s.BalanceCents != 0 {
		t.Fatalf("balance after the payment = %+v %v", s, err)
	}
	if _, _, err := st.CreditSettleCharge(ctx, "chg_unknownunknownunknownun", "paid", "", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("settle of an unknown charge = %v", err)
	}
}

// TestCreditUsageBatchWaitsForTheMonthClose (round 2, item 11): a usage
// batch takes the ref's lock the month close takes. A close in flight (here
// a transaction holding the lock with its invoice written, not committed)
// makes the batch wait; the batch then sees the month closed and bills the
// record in the next one, so no record lands in a month already summed.
func TestCreditUsageBatchWaitsForTheMonthClose(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	w, _, err := st.CreditEnsureRef(ctx, "node:sb", "org_a", now)
	if err != nil {
		t.Fatal(err)
	}
	closing, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closing.Rollback(ctx) }()
	if _, err := closing.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('credit_ref:' || $1 || '/' || $2))`, "node:sb", "org_a"); err != nil {
		t.Fatal(err)
	}
	if _, err := closing.Exec(ctx, `INSERT INTO credit_invoices (invoice_id, client, org, wallet_id, period, usage_cents, credit_applied_cents,
		billed_cents, forgiven_cents, status, provider, created_at, updated_at) VALUES ('inv_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'node:sb', 'org_a', $1,
		'2026-11', 0, 0, 0, 0, 'paid', 'simulated', $2, $2)`, w.WalletID, now); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		recs := []store.CreditUsageRecord{{Org: "org_a", WindowStart: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), Minutes: 5, VCPUSeconds: 900}}
		_, _, _, err := st.CreditUsageBatch(ctx, "node:sb", 1, strings.Repeat("b", 64), recs, now)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the batch did not wait for the close in flight (err %v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := closing.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var period string
	if err := st.Pool().QueryRow(ctx, `SELECT period FROM credit_usage WHERE client = 'node:sb' AND org = 'org_a'`).Scan(&period); err != nil {
		t.Fatal(err)
	}
	if period != "2026-12" {
		t.Fatalf("the record landed in %s, want 2026-12 (the next month not closed)", period)
	}
}

// TestCreditClaimFirstWins: one verified month per card, fleet-wide.
func TestCreditClaimFirstWins(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	a, _, _ := st.CreditEnsureRef(ctx, "node:sb", "org_a", now)
	b, _, _ := st.CreditEnsureRef(ctx, "node:two", "org_b", now)
	if o, won, err := st.CreditClaimCard(ctx, "fp_x", "node:sb", "org_a", a.WalletID, now); err != nil || !won || o.WalletID != a.WalletID {
		t.Fatalf("first claim = %+v %v %v", o, won, err)
	}
	if o, won, err := st.CreditClaimCard(ctx, "fp_x", "node:two", "org_b", b.WalletID, now); err != nil || won || o.Client != "node:sb" {
		t.Fatalf("second claim = %+v %v %v", o, won, err)
	}
	if ok, _ := st.CreditOwnsClaim(ctx, b.WalletID); ok {
		t.Fatal("the losing wallet owns a claim")
	}
}
