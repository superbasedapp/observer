package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// closeTestWallet is a wallet with a chargeable card and a debt of
// novCents in November and decCents in December (usage rows of each
// month).
func closeTestWallet(t *testing.T, st *store.Store, novCents, decCents int64) string {
	t.Helper()
	ctx, now := context.Background(), time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	w, _, err := st.CreditEnsureRef(ctx, "node:sb", "org_close", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreditSaveCard(ctx, store.CreditCard{
		WalletID: w.WalletID, Provider: "paddle", Chargeable: true, PM: "pm_close",
		PaddleSubscriptionID: "sub_close", SavedAt: now.AddDate(0, -1, 0),
	}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct {
		period string
		cents  int64
	}{{"2026-11", novCents}, {"2026-12", decCents}} {
		if _, err := st.CreditAdd(ctx, w.WalletID, store.CreditEntry{
			Kind: credits.KindUsage, Product: "sandbox", Cents: -u.cents,
			SourceRef: "usage:sandbox:test/" + u.period, Period: u.period, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return w.WalletID
}

// planAll charges everything owed (no cap), as a simulated provider.
func planAll(v store.CreditCloseView) (credits.ClosePlan, string) {
	owed := credits.Owed(v.BalanceCents, v.OwedChargeCents)
	return credits.ClosePlan{OwedCents: owed, ChargeCents: owed}, "simulated"
}

// TestCreditCloseWalletIsOneMonthUnderTheWalletLock (round 3, item 5): a
// month close sees its month's debt only (a later month's rows are that
// close's), and two closes of one wallet take turns under its lock: the
// close of December started while November's is planning waits for it,
// then sees November's charge as owed, so November is never billed twice.
func TestCreditCloseWalletIsOneMonthUnderTheWalletLock(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	wallet := closeTestWallet(t, st, 9000, 6000)

	inNov, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	var nov, dec store.CreditCloseOutcome
	var novErr, decErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		nov, novErr = st.CreditCloseWallet(ctx, wallet, "2026-11", now, func(v store.CreditCloseView) (credits.ClosePlan, string) {
			close(inNov)
			<-release
			return planAll(v)
		})
	}()
	<-inNov
	var decView store.CreditCloseView
	decStarted := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(decStarted)
		dec, decErr = st.CreditCloseWallet(ctx, wallet, "2026-12", now, func(v store.CreditCloseView) (credits.ClosePlan, string) {
			decView = v
			return planAll(v)
		})
	}()
	<-decStarted
	time.Sleep(300 * time.Millisecond) // December's close is waiting on the lock now
	close(release)
	wg.Wait()
	if novErr != nil || decErr != nil {
		t.Fatalf("closes: %v / %v", novErr, decErr)
	}
	if nov.View.BalanceCents != -9000 || nov.Charge.Cents != 9000 {
		t.Fatalf("November = balance %d, charge %+v; want only November's $90", nov.View.BalanceCents, nov.Charge)
	}
	// November's simulated charge settled paid in its transaction:
	// December, waiting on the lock, sees its payment in the balance.
	if decView.BalanceCents != -6000 || decView.OwedChargeCents != 0 {
		t.Fatalf("December's view = %+v; want November's charge in it", decView)
	}
	if dec.Charge.Cents != 6000 {
		t.Fatalf("December's charge = %+v; want $60, November not billed again", dec.Charge)
	}

	// A close of a month already charged (the hourly pass after the
	// deletion) plans nothing: the first close's charge comes back.
	again, err := st.CreditCloseWallet(ctx, wallet, "2026-11", now, func(store.CreditCloseView) (credits.ClosePlan, string) {
		t.Fatal("planned a month already charged")
		return credits.ClosePlan{}, ""
	})
	if err != nil || again.Opened || !again.View.Existing || again.Charge.ChargeID != nov.Charge.ChargeID {
		t.Fatalf("second November close = %+v %v", again, err)
	}
}

// TestCreditLinkRefusedWhileAChargeIsUnpaid (round 3, item 7): a link
// would move the old wallet's debt while its monthly charge still collects
// it, so the new wallet's close would charge it again. It is refused until
// the charge is paid; an identity bind leaves that ref where it is and
// moves it on a later bind.
func TestCreditLinkRefusedWhileAChargeIsUnpaid(t *testing.T) {
	st := store.New(cloudtestpg.NewDB(t))
	ctx, now := context.Background(), time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	from := closeTestWallet(t, st, 5000, 0)
	out, err := st.CreditCloseWallet(ctx, from, "2026-11", now, func(v store.CreditCloseView) (credits.ClosePlan, string) {
		p, _ := planAll(v)
		return p, "paddle"
	})
	if err != nil || !out.Send || out.Charge.Cents != 5000 {
		t.Fatalf("November close = %+v %v", out, err)
	}
	to, _, err := st.CreditEnsureRef(ctx, "node:other", "org_to", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreditLinkRef(ctx, "node:sb", "org_close", to.WalletID, now); !errors.Is(err, store.ErrUnpaidCharge) {
		t.Fatalf("link with the charge pending = %v, want ErrUnpaidCharge", err)
	}
	identity := credits.IdentityOfAccount("00000000-0000-4000-8000-00000000c10e")
	if _, _, err := st.CreditBindIdentity(ctx, to.WalletID, identity, now); err != nil {
		t.Fatal(err)
	}
	if owner, moved, err := st.CreditBindIdentity(ctx, from, identity, now); err != nil || owner != to.WalletID || moved != 0 {
		t.Fatalf("bind with the charge pending = %s %d %v; want the ref left where it is", owner, moved, err)
	}
	if sums, err := st.CreditSums(ctx, to.WalletID); err != nil || sums.BalanceCents != 0 {
		t.Fatalf("new wallet = %+v %v; want no debt moved", sums, err)
	}
	if _, _, err := st.CreditSettleCharge(ctx, out.Charge.ChargeID, "paid", "txn_paid", now); err != nil {
		t.Fatal(err)
	}
	if owner, moved, err := st.CreditBindIdentity(ctx, from, identity, now); err != nil || owner != to.WalletID || moved != 1 {
		t.Fatalf("bind once paid = %s %d %v; want the ref moved", owner, moved, err)
	}
	if sums, err := st.CreditSums(ctx, to.WalletID); err != nil || sums.BalanceCents != 0 {
		t.Fatalf("new wallet after the link = %+v %v; want nothing owed (the month was paid)", sums, err)
	}
}
