package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
)

// credits_close.go is the wallet's month close in one transaction under the
// wallet's own lock (round 3, item 5): the month's view is read in one
// snapshot, the plan is made from it, and its write-offs and its charge are
// written before the lock is let go. Two closers of a wallet (the hourly
// pass, an account deletion's final charge) take turns, and the second
// finds the first one's charge.
//
// Lock order. Every transaction that takes more than one of the usage
// credits advisory locks takes them in this order, so two never wait on
// each other:
//
//  1. the account billing lock (lockAccountBillingTx);
//  2. credit_usage:<client> (CreditUsageBatch);
//  3. credit_starter:<client> (CreditAddStarter);
//  4. credit_ref:<client>/<org>, sorted by org (lockCreditRefTx);
//  5. credit_wallet:<wallet id>, sorted by wallet id (lockCreditWalletTx).
//
// A transaction holding a wallet lock never takes a ref lock: the month
// close of a wallet (CreditCloseWallet) takes only its wallet's, and a
// link (CreditLinkRef) takes the ref's, then both wallets', sorted. An
// account deletion (closeAccountCreditsTx) takes the portal ref's, then
// its wallets', then orphans the charge rows before it touches a wallet,
// card or ref row: a row is always taken charge first, then wallet, the
// order every settle, write-off and reopen uses.

// lockCreditWalletTx takes a wallet's advisory lock for the transaction.
// It is the one owner of the credit_wallet key.
func lockCreditWalletTx(ctx context.Context, tx pgx.Tx, walletIDs ...string) error {
	ids := slices.Compact(slices.Sorted(slices.Values(walletIDs)))
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('credit_wallet:' || $1, 0))`, id); err != nil {
			return err
		}
	}
	return nil
}

// CreditCloseView is a wallet as its close of one month sees it.
// BalanceCents and OwedChargeCents are read in one statement (one
// snapshot): a charge settling between two reads cannot be counted both as
// paid in the balance and as still owed, or as neither.
type CreditCloseView struct {
	Wallet CreditWallet
	// BalanceCents is the ledger's sum as of the month: every row of the
	// month or an earlier one, and every row of no month (grants,
	// top-ups, transfers, refunds). A later month's rows (its usage, its
	// payment) are its own close's.
	BalanceCents int64
	// OwedChargeCents are the monthly charges of the month or an earlier
	// one still owed (pending, or failed and waiting for a card).
	OwedChargeCents int64
	// Card is the card on file (HasCard false: none was saved).
	Card    CreditCard
	HasCard bool
	// Changes are the cap changes since the month began.
	Changes []credits.CapChange
	// Charge is the month's charge when it has one (Existing true): the
	// month is closed already and nothing is planned again.
	Charge   CreditCharge
	Existing bool
	// Later is a later month's charge: that close counted this month's
	// debt already, so this one plans nothing.
	Later bool
}

// CreditCloseOutcome is what CreditCloseWallet planned and wrote.
type CreditCloseOutcome struct {
	View CreditCloseView
	Plan credits.ClosePlan
	// WrittenOffCents are the write-offs it added (past the cap, no card).
	WrittenOffCents int64
	// Charge is the month's charge when it opened one (Opened) or found
	// one (View.Existing). Send says it is to be sent now: opened, not
	// waiting for a card or a hold, and not settled in the transaction
	// (a simulated provider's).
	Charge CreditCharge
	Opened bool
	Send   bool
}

// CreditClosePlanner plans a month from its view: the plan, and the
// provider the charge is recorded with.
type CreditClosePlanner func(v CreditCloseView) (credits.ClosePlan, string)

// creditCloseViewTx reads a wallet's close view of period.
func creditCloseViewTx(ctx context.Context, tx pgx.Tx, walletID, period string) (CreditCloseView, error) {
	var v CreditCloseView
	start, _, err := credits.PeriodBounds(period)
	if err != nil {
		return v, err
	}
	if v.Wallet, err = scanCreditWallet(tx.QueryRow(ctx, `SELECT `+creditWalletCols+` FROM credit_wallets w WHERE w.wallet_id = $1`, walletID)); err != nil {
		return v, err
	}
	var chargeID *string
	if err := tx.QueryRow(ctx, `SELECT
			(SELECT COALESCE(SUM(cents), 0) FROM credit_ledger WHERE wallet_id = $1 AND (period IS NULL OR period <= $2)),
			(SELECT COALESCE(SUM(cents), 0) FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND ref <= $2 AND status IN ('pending', 'failed')),
			(SELECT charge_id FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND ref = $2),
			EXISTS (SELECT 1 FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND ref > $2)`, walletID, period).
		Scan(&v.BalanceCents, &v.OwedChargeCents, &chargeID, &v.Later); err != nil {
		return v, err
	}
	if chargeID != nil {
		if v.Charge, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE charge_id = $1`, *chargeID)); err != nil {
			return v, err
		}
		v.Existing = true
	}
	switch v.Card, err = creditCardWhereTx(ctx, tx, `wallet_id = $1`, walletID); {
	case err == nil:
		v.HasCard = true
	case !errors.Is(err, ErrNotFound):
		return v, err
	}
	v.Changes, err = creditCapChangesTx(ctx, tx, walletID, start)
	return v, err
}

// CreditCloseViewOf reads a wallet's close view of period without closing
// anything (the deletion's confirmation, FinalChargePreview).
func (s *Store) CreditCloseViewOf(ctx context.Context, walletID, period string) (CreditCloseView, error) {
	var v CreditCloseView
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		v, err = creditCloseViewTx(ctx, tx, walletID, period)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditCloseViewOf: %w", err)
	}
	return v, err
}

// CreditCloseWallet closes a wallet's month once (design section 2.1),
// under the wallet's lock: it reads the month's view, and unless the month
// has its charge already (or a later month has one) it writes what plan
// says: the write-offs past the cap and with no card (each spread onto the
// month's invoices), and the charge, opened waiting (retry) when wait says
// so, settled paid when the provider is simulated, else left to be sent by
// the caller after the commit (Send). A month that bills nothing but wrote
// something off settles its invoices.
func (s *Store) CreditCloseWallet(ctx context.Context, walletID, period string, now time.Time, plan CreditClosePlanner) (CreditCloseOutcome, error) {
	var out CreditCloseOutcome
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockCreditWalletTx(ctx, tx, walletID); err != nil {
			return err
		}
		v, err := creditCloseViewTx(ctx, tx, walletID, period)
		if err != nil {
			return err
		}
		out.View = v
		if v.Existing {
			out.Charge = v.Charge
			return nil
		}
		if v.Later {
			return nil
		}
		p, provider := plan(v)
		out.Plan = p
		for _, wo := range []struct {
			cents      int64
			ref, words string
		}{
			{p.OverCapCents, "writeoff:cap:" + period, "past the monthly spend cap: not billed"},
			{p.NoCardCents, "writeoff:nocard:" + period, "no card on file at the month close: not billed"},
		} {
			if wo.cents <= 0 {
				continue
			}
			added, err := creditWriteOffMonthTx(ctx, tx, walletID, CreditEntry{Kind: credits.KindWriteOff, Cents: wo.cents, SourceRef: wo.ref, Period: period, Note: wo.words, CreatedAt: now}, now)
			if err != nil {
				return err
			}
			if added {
				out.WrittenOffCents += wo.cents
			}
		}
		if p.ChargeCents <= 0 {
			if out.WrittenOffCents > 0 {
				_, err := creditSetInvoicesStatusTx(ctx, tx, walletID, period, "paid", now)
				return err
			}
			return nil
		}
		state, why := credits.SendState(""), ""
		switch {
		case p.Wait:
			state, why = credits.SendRetry, "no card on file: waits for one"
		case v.Wallet.Held:
			state, why = credits.SendRetry, "wallet held: waits for the hold to be lifted"
		}
		if out.Charge, err = scanCreditCharge(tx.QueryRow(ctx, `INSERT INTO credit_charges (charge_id, wallet_id, kind, ref, cents, status, provider,
				provider_ref, send_state, send_error, created_at, updated_at)
			VALUES ($1,$2,'monthly',$3,$4,'pending',$5,'',COALESCE(NULLIF($6, ''), 'sending'),$7,$8,$8) RETURNING `+creditChargeCols,
			NewCreditID("chg_"), walletID, period, p.ChargeCents, provider, string(state), why, now)); err != nil {
			return err
		}
		out.Opened = true
		if state != "" {
			return nil
		}
		if provider == "simulated" {
			out.Charge, _, err = creditSettleChargeTx(ctx, tx, out.Charge.ChargeID, "paid", "simulated-"+period, now)
			return err
		}
		out.Send = true
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.CreditCloseWallet: %w", err)
	}
	return out, nil
}

// CreditPeriodsToClose lists the months an account deletion's final charge
// closes on a wallet, oldest first: every month with usage not closed yet
// on any of its refs, every month from since on closed on a ref (an
// invoice) with no monthly charge yet (the hourly pass has not reached
// it), and current.
func (s *Store) CreditPeriodsToClose(ctx context.Context, walletID, since, current string) ([]string, error) {
	var out []string
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT period FROM (
				SELECT u.period FROM credit_usage u JOIN credit_wallet_refs r ON r.client = u.client AND r.org = u.org
				 WHERE r.wallet_id = $1 AND NOT EXISTS (SELECT 1 FROM credit_invoices i WHERE i.client = u.client AND i.org = u.org AND i.period = u.period)
				UNION
				SELECT i.period FROM credit_invoices i WHERE i.wallet_id = $1 AND i.period >= $2
				   AND NOT EXISTS (SELECT 1 FROM credit_charges c WHERE c.wallet_id = $1 AND c.kind = 'monthly' AND c.ref = i.period)
				UNION
				SELECT $3::text) p ORDER BY period`, walletID, since, current)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditPeriodsToClose: %w", err)
	}
	return out, nil
}
