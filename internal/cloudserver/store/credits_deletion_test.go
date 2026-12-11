package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudcontract"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// credits_deletion_test.go: an account deletion cancels the Usage
// subscription of every card on file of the account's usage-credits wallets
// through the same billing seam, BEFORE anything is deleted, then removes
// the cards (the worker's charge pass needs a chargeable card) and closes the
// account's own wallet. A cancellation that fails refuses the deletion with
// the card still on file. No Paddle call: fakeBilling stands in.

// creditPortalCard opens the account's own wallet and saves a card on it.
func (f deletionBillingFixture) creditPortalCard(t *testing.T, provider, sub string) string {
	t.Helper()
	ctx := context.Background()
	w, _, err := f.s.CreditPortalWallet(ctx, f.acct, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.CreditSaveCard(ctx, store.CreditCard{
		WalletID: w.WalletID, Provider: provider, Chargeable: true, PM: "pm_" + provider,
		PaddleSubscriptionID: sub, SavedAt: f.now,
	}); err != nil {
		t.Fatal(err)
	}
	return w.WalletID
}

func TestAccountDeletionCancelsTheUsageSubscription(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	f.insertSubscription(t, "sub_acct", "plus_beta", "active", "")
	wallet := f.creditPortalCard(t, "paddle", "sub_usage")

	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); err != nil {
		t.Fatalf("deletion: %v", err)
	}
	if got := f.billing.canceled(); !slices.Equal(got, []string{"sub_acct", "sub_usage"}) {
		t.Fatalf("canceled %v, want [sub_acct sub_usage]", got)
	}
	var scopes []string
	for _, a := range f.auditRows(t, "deletion_billing_canceled") {
		scopes = append(scopes, a["scope"])
	}
	if !slices.Contains(scopes, "credits") {
		t.Fatalf("audit scopes %v, want one credits", scopes)
	}
	card, err := f.s.CreditCardOf(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if !card.Removed || card.Chargeable {
		t.Fatalf("card after deletion: removed=%v chargeable=%v, want removed and not chargeable", card.Removed, card.Chargeable)
	}
	w, err := f.s.CreditWalletByID(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Closed {
		t.Fatal("the account's own wallet is still open after the deletion")
	}
}

func TestAccountDeletionRemovesASimulatedCardWithoutACancel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	wallet := f.creditPortalCard(t, "simulated", "")
	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); err != nil {
		t.Fatalf("deletion: %v", err)
	}
	if got := f.billing.canceled(); len(got) != 0 {
		t.Fatalf("canceled %v, want nothing (a simulated card has no Paddle subscription)", got)
	}
	card, err := f.s.CreditCardOf(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if !card.Removed {
		t.Fatal("simulated card still on file after the deletion")
	}
}

func TestAccountDeletionRefusedWhenTheUsageCancelFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	wallet := f.creditPortalCard(t, "paddle", "sub_usage")
	f.billing.setFail(errors.New("paddle down"))
	_, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now)
	var ce *store.BillingCancelError
	if !errors.As(err, &ce) || ce.SubscriptionID != "sub_usage" {
		t.Fatalf("deletion err = %v, want a BillingCancelError for sub_usage", err)
	}
	f.assertNothingDeleted(t, 0)
	card, err := f.s.CreditCardOf(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if card.Removed || !card.Chargeable {
		t.Fatal("a refused deletion removed the card")
	}
	// Without a billing seam the Usage subscription refuses the deletion too.
	f.s.SetDeletionBilling(nil)
	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); !errors.As(err, &ce) || ce.Reason != store.BillingCancelUnavailable {
		t.Fatalf("deletion without a seam: %v, want BillingCancelUnavailable", err)
	}
}

// TestExportCarriesCredits: the account export carries the account's own
// usage-credits wallet (its card's display facts, its ledger), never the
// card's Paddle ids.
func TestExportCarriesCredits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	wallet := f.creditPortalCard(t, "paddle", "sub_usagesecret")
	if _, err := f.s.CreditAdd(ctx, wallet, store.CreditEntry{
		Kind: "grant", Cents: 1000, SourceRef: "grant:starter", Note: "starter", CreatedAt: f.now,
	}); err != nil {
		t.Fatal(err)
	}
	meta, err := f.s.CreateExportArtifact(ctx, f.acct, f.now)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := f.s.GetExportArtifact(ctx, f.acct, meta.ID, f.now)
	if err != nil {
		t.Fatal(err)
	}
	var doc cloudcontract.AccountExport
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Credits) != 1 || doc.Credits[0].WalletID != wallet {
		t.Fatalf("credits = %+v, want the account's wallet %s", doc.Credits, wallet)
	}
	w := doc.Credits[0]
	if w.Card == nil || len(w.Ledger) != 1 || w.Ledger[0].Cents != 1000 || w.Ledger[0].Kind != "grant" {
		t.Fatalf("wallet export = %+v, want the card and the 1000-cent grant", w)
	}
	if strings.Contains(string(body), "sub_usagesecret") {
		t.Fatal("the export carries the card's Paddle subscription id")
	}
}

// TestAccountDeletionSendsTheFinalChargeFirst: the usage-credits final
// charge (SetDeletionCredits) runs once the deletion is decided, after the
// plan subscriptions are canceled and before the Usage subscription is,
// while the card is still on file (round 3, item 1). A plan cancellation
// Paddle refuses stops the deletion before the final charge, so the month
// is not closed under an account that stays in use. An error reading or
// writing the billing record refuses the deletion with the Usage
// subscription not canceled.
func TestAccountDeletionSendsTheFinalChargeFirst(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	f.insertSubscription(t, "sub_plan_first", "plus_beta", "active", "")
	wallet := f.creditPortalCard(t, "paddle", "sub_usage_final")
	var calls [][]string
	f.s.SetDeletionCredits(func(ctx context.Context, acct string) error {
		if acct != f.acct {
			t.Errorf("final charge for %s, want %s", acct, f.acct)
		}
		card, err := f.s.CreditCardOf(ctx, wallet)
		if err != nil || !card.Chargeable || card.Removed {
			t.Errorf("card at the final charge = %+v %v, want still on file", card, err)
		}
		calls = append(calls, f.billing.canceled())
		return nil
	})
	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); err != nil {
		t.Fatalf("deletion: %v", err)
	}
	if len(calls) != 1 || !slices.Equal(calls[0], []string{"sub_plan_first"}) {
		t.Fatalf("canceled before the final charge = %v, want once, after [sub_plan_first]", calls)
	}
	if got := f.billing.canceled(); !slices.Equal(got, []string{"sub_plan_first", "sub_usage_final"}) {
		t.Fatalf("canceled = %v, want the plan, then the Usage subscription", got)
	}

	// A plan cancellation Paddle refuses: no final charge, nothing closed.
	r := newDeletionBillingFixture(t)
	r.insertSubscription(t, "sub_plan_refused", "plus_beta", "active", "")
	r.creditPortalCard(t, "paddle", "sub_usage_kept")
	r.billing.setFail(errors.New("paddle says no"))
	charged := 0
	r.s.SetDeletionCredits(func(context.Context, string) error { charged++; return nil })
	if _, err := r.s.CreateDeletionRequest(ctx, r.acct, r.now); err == nil {
		t.Fatal("deletion with a refused plan cancellation went through")
	}
	if charged != 0 || slices.Contains(r.billing.canceled(), "sub_usage_kept") {
		t.Fatalf("after a refused plan cancellation: %d final charges, canceled %v; want none", charged, r.billing.canceled())
	}

	g := newDeletionBillingFixture(t)
	gw := g.creditPortalCard(t, "paddle", "sub_usage_final_err")
	g.s.SetDeletionCredits(func(context.Context, string) error { return errors.New("store down") })
	if _, err := g.s.CreateDeletionRequest(ctx, g.acct, g.now); err == nil || !strings.Contains(err.Error(), "final charge") {
		t.Fatalf("deletion with a failing final charge = %v, want refused", err)
	}
	if got := g.billing.canceled(); slices.Contains(got, "sub_usage_final_err") {
		t.Fatalf("canceled %v before the final charge succeeded", got)
	}
	if card, err := g.s.CreditCardOf(ctx, gw); err != nil || card.Removed {
		t.Fatalf("card after the refused deletion = %+v %v, want still on file", card, err)
	}
}

// TestAccountDeletionLeavesALinkedOrgWithNoCard (round 3, item 4): a
// SandHold org linked to the account's wallet keeps the wallet open after
// the deletion, as an unlinked org's would be with no card: the card is
// removed and its history (card_since) cleared, so what the org owes from
// then on is written off at its month close, never kept for a card.
func TestAccountDeletionLeavesALinkedOrgWithNoCard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	wallet := f.creditPortalCard(t, "paddle", "sub_usage_linked")
	if _, _, err := f.s.CreditEnsureRef(ctx, "node:sb", "org_linked", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreditLinkRef(ctx, "node:sb", "org_linked", wallet, f.now); err != nil {
		t.Fatal(err)
	}
	if w, err := f.s.CreditWalletByID(ctx, wallet); err != nil || w.CardSince == nil {
		t.Fatalf("wallet before = %+v %v; want a card history", w, err)
	}
	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); err != nil {
		t.Fatalf("deletion: %v", err)
	}
	w, err := f.s.CreditWalletByID(ctx, wallet)
	if err != nil || w.Closed || w.CardSince != nil {
		t.Fatalf("wallet after = %+v %v; want open, with no card history", w, err)
	}
	if card, err := f.s.CreditCardOf(ctx, wallet); err != nil || !card.Removed {
		t.Fatalf("card after = %+v %v; want removed", card, err)
	}
}
