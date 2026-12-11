package store

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
)

// credits.go is the one SQL seam of usage credits (cloud migration 0168;
// design docs/plans/credits-billing-design-2026-12-07.md). Every credit_*
// table is written here and nowhere else. The decisions are the pure
// internal/cloudserver/credits package's; the flows that combine several
// calls are internal/cloudserver/creditsvc's.

// creditIDEncoding mints ids of 26 lower-case letters and digits.
var creditIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewCreditID mints an id: prefix ("acc_", "cus_", "inv_", "chg_", "ses_",
// "bpm_") and 26 lower-case letters or digits from 128 random bits.
func NewCreditID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + strings.ToLower(creditIDEncoding.EncodeToString(b))
}

// CreditWallet is a billing account.
type CreditWallet struct {
	WalletID          string
	CustomerID        string
	ObserverAccountID string
	CapCents          int64
	Held              bool
	HeldReason        string
	PaymentFailed     bool
	// AutoTopUpOff is why auto top-up is off ("" when it is on).
	AutoTopUpOff string
	Closed       bool
	// CardSince is when a chargeable card was first on file (nil: never).
	CardSince *time.Time
	CreatedAt time.Time
}

//nolint:gosec // G101: a column list, not a credential
const creditWalletCols = `w.wallet_id, w.customer_id, COALESCE(w.observer_account_id::text, ''), w.cap_cents, w.held, w.held_reason,
	w.payment_failed, w.auto_topup_off, w.closed_at IS NOT NULL, w.card_since, w.created_at`

func scanCreditWallet(row pgx.Row) (CreditWallet, error) {
	var w CreditWallet
	err := row.Scan(&w.WalletID, &w.CustomerID, &w.ObserverAccountID, &w.CapCents, &w.Held, &w.HeldReason, &w.PaymentFailed, &w.AutoTopUpOff, &w.Closed, &w.CardSince, &w.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// CreditRef is a (client, org) pair reaching a wallet.
type CreditRef struct {
	Client   string
	Org      string
	WalletID string
	Closed   bool
}

// creditEnsureRefTx returns the ref's wallet, creating the wallet and the
// ref when the ref is new.
func creditEnsureRefTx(ctx context.Context, tx pgx.Tx, client, org string, now time.Time) (CreditWallet, bool, error) {
	w, err := scanCreditWallet(tx.QueryRow(ctx, `SELECT `+creditWalletCols+`
		FROM credit_wallet_refs r JOIN credit_wallets w ON w.wallet_id = r.wallet_id
		WHERE r.client = $1 AND r.org = $2`, client, org))
	if err == nil || !errors.Is(err, ErrNotFound) {
		return w, false, err
	}
	w = CreditWallet{WalletID: NewCreditID("acc_"), CustomerID: NewCreditID("cus_"), CapCents: credits.DefaultCapCents, CreatedAt: now}
	if _, err := tx.Exec(ctx, `INSERT INTO credit_wallets (wallet_id, customer_id, cap_cents, created_at, updated_at) VALUES ($1,$2,$3,$4,$4)`,
		w.WalletID, w.CustomerID, w.CapCents, now); err != nil {
		return w, false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credit_wallet_refs (client, org, wallet_id, created_at) VALUES ($1,$2,$3,$4)`,
		client, org, w.WalletID, now); err != nil {
		return w, false, err
	}
	return w, true, nil
}

// CreditEnsureRef returns the (client, org) ref's wallet, opening one when
// the ref is new (created reports that).
func (s *Store) CreditEnsureRef(ctx context.Context, client, org string, now time.Time) (w CreditWallet, created bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockCreditRefTx(ctx, tx, client, org); err != nil {
			return err
		}
		w, created, err = creditEnsureRefTx(ctx, tx, client, org, now)
		return err
	})
	if err != nil {
		return w, false, fmt.Errorf("cloudserver/store.CreditEnsureRef: %w", err)
	}
	return w, created, nil
}

// CreditRefWallet returns a ref and its wallet (ErrNotFound when the ref is
// unknown).
func (s *Store) CreditRefWallet(ctx context.Context, client, org string) (CreditRef, CreditWallet, error) {
	var ref CreditRef
	var w CreditWallet
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT r.closed_at IS NOT NULL, `+creditWalletCols+`
			FROM credit_wallet_refs r JOIN credit_wallets w ON w.wallet_id = r.wallet_id
			WHERE r.client = $1 AND r.org = $2`, client, org)
		err := row.Scan(&ref.Closed, &w.WalletID, &w.CustomerID, &w.ObserverAccountID, &w.CapCents, &w.Held, &w.HeldReason,
			&w.PaymentFailed, &w.AutoTopUpOff, &w.Closed, &w.CardSince, &w.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	ref.Client, ref.Org, ref.WalletID = client, org, w.WalletID
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditRefWallet: %w", err)
	}
	return ref, w, err
}

// CreditWalletByID returns a wallet.
func (s *Store) CreditWalletByID(ctx context.Context, walletID string) (CreditWallet, error) {
	var w CreditWallet
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		w, err = scanCreditWallet(tx.QueryRow(ctx, `SELECT `+creditWalletCols+` FROM credit_wallets w WHERE w.wallet_id = $1`, walletID))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditWalletByID: %w", err)
	}
	return w, err
}

// CreditPortalClient is the contract client Observer's own products use;
// a signed-in account's own wallet is its ref (app:observer-cloud,
// acct:<account id>).
const CreditPortalClient = "app:observer-cloud" //nolint:gosec // G101: a client name, not a credential

// CreditPortalOrg is the org of an account's own wallet ref.
func CreditPortalOrg(accountID string) string { return "acct:" + accountID }

// CreditPortalWallet returns the signed-in account's own wallet, opening it
// (with its owner recorded) when it is new.
func (s *Store) CreditPortalWallet(ctx context.Context, accountID string, now time.Time) (CreditWallet, bool, error) {
	var w CreditWallet
	var created bool
	org := CreditPortalOrg(accountID)
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockCreditRefTx(ctx, tx, CreditPortalClient, org); err != nil {
			return err
		}
		var err error
		w, created, err = creditEnsureRefTx(ctx, tx, CreditPortalClient, org, now)
		if err != nil || !created {
			return err
		}
		w.ObserverAccountID = accountID
		_, err = tx.Exec(ctx, `UPDATE credit_wallets SET observer_account_id = $2::uuid, updated_at = $3 WHERE wallet_id = $1`, w.WalletID, accountID, now)
		return err
	})
	if err != nil {
		return w, false, fmt.Errorf("cloudserver/store.CreditPortalWallet: %w", err)
	}
	return w, created, nil
}

// CreditRefsOf lists a wallet's refs.
func (s *Store) CreditRefsOf(ctx context.Context, walletID string) ([]CreditRef, error) {
	var out []CreditRef
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT client, org, closed_at IS NOT NULL FROM credit_wallet_refs WHERE wallet_id = $1 ORDER BY created_at, client, org`, walletID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r := CreditRef{WalletID: walletID}
			if err := rows.Scan(&r.Client, &r.Org, &r.Closed); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditRefsOf: %w", err)
	}
	return out, nil
}

// CreditEntry is one ledger row.
type CreditEntry struct {
	Kind      string
	Product   string
	Cents     int64
	SourceRef string
	Period    string
	Note      string
	CreatedAt time.Time
}

func creditAddTx(ctx context.Context, tx pgx.Tx, walletID string, e CreditEntry) (bool, error) {
	ct, err := tx.Exec(ctx, `INSERT INTO credit_ledger (wallet_id, kind, product, cents, source_ref, period, note, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (wallet_id, source_ref) DO NOTHING`,
		walletID, e.Kind, nullIfEmpty(e.Product), e.Cents, e.SourceRef, nullIfEmpty(e.Period), e.Note, e.CreatedAt)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// CreditAdd appends a ledger row; added is false when its source_ref is
// already in the wallet's ledger (idempotent). The events are appended in
// the same transaction, only when the row was added: a redelivery that
// finds the row emits nothing, and a crash loses neither.
func (s *Store) CreditAdd(ctx context.Context, walletID string, e CreditEntry, evs ...CreditEventOut) (added bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		added, err = creditAddTx(ctx, tx, walletID, e)
		if err != nil || !added {
			return err
		}
		return creditEmitAllTx(ctx, tx, walletID, evs, e.CreatedAt)
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditAdd: %w", err)
	}
	return added, nil
}

// CreditSums are a wallet's ledger totals.
type CreditSums struct {
	BalanceCents int64
	// GrantCents is every grant row (and imported grant) of the wallet.
	GrantCents int64
	// ImportCents is every paid row imported from a node.
	ImportCents int64
	// RefundCents is every refund row (refunds and chargebacks of paid
	// credit, less their reversals).
	RefundCents int64
	// PaidCents is the credit paid for: top-ups, imports, transfers in,
	// less refunds.
	PaidCents int64
}

func creditSumsTx(ctx context.Context, tx pgx.Tx, walletID string) (CreditSums, error) {
	var s CreditSums
	err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(cents), 0), COALESCE(SUM(cents) FILTER (WHERE kind = 'grant'), 0),
		COALESCE(SUM(cents) FILTER (WHERE kind = 'import'), 0), COALESCE(SUM(cents) FILTER (WHERE kind = 'refund'), 0),
		COALESCE(SUM(cents) FILTER (WHERE kind IN ('topup', 'import', 'transfer', 'refund')), 0)
		FROM credit_ledger WHERE wallet_id = $1`, walletID).Scan(&s.BalanceCents, &s.GrantCents, &s.ImportCents, &s.RefundCents, &s.PaidCents)
	return s, err
}

// CreditSums returns a wallet's balance and grant total.
func (s *Store) CreditSums(ctx context.Context, walletID string) (CreditSums, error) {
	var out CreditSums
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = creditSumsTx(ctx, tx, walletID)
		return err
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.CreditSums: %w", err)
	}
	return out, nil
}

// CreditLedger lists a wallet's newest ledger rows.
func (s *Store) CreditLedger(ctx context.Context, walletID string, limit int) ([]CreditEntry, error) {
	var out []CreditEntry
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, COALESCE(product, ''), cents, source_ref, COALESCE(period, ''), note, created_at
			FROM credit_ledger WHERE wallet_id = $1 ORDER BY id DESC LIMIT $2`, walletID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e CreditEntry
			if err := rows.Scan(&e.Kind, &e.Product, &e.Cents, &e.SourceRef, &e.Period, &e.Note, &e.CreatedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditLedger: %w", err)
	}
	return out, nil
}

// CreditGrantRows lists a wallet's grant rows (kind grant), oldest first.
func (s *Store) CreditGrantRows(ctx context.Context, walletID string) ([]CreditEntry, error) {
	var out []CreditEntry
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, COALESCE(product, ''), cents, source_ref, COALESCE(period, ''), note, created_at
			FROM credit_ledger WHERE wallet_id = $1 AND kind = 'grant' ORDER BY id`, walletID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e CreditEntry
			if err := rows.Scan(&e.Kind, &e.Product, &e.Cents, &e.SourceRef, &e.Period, &e.Note, &e.CreatedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditGrantRows: %w", err)
	}
	return out, nil
}

// CreditUsageByProduct sums a wallet's usage rows per product and period
// (cents as positive amounts), newest period first.
func (s *Store) CreditUsageByProduct(ctx context.Context, walletID string, periods int) ([]CreditProductUsage, error) {
	var out []CreditProductUsage
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT period, product, -SUM(cents) FROM credit_ledger
			WHERE wallet_id = $1 AND kind = 'usage' AND period IN (
				SELECT DISTINCT period FROM credit_ledger WHERE wallet_id = $1 AND kind = 'usage' ORDER BY period DESC LIMIT $2)
			GROUP BY period, product ORDER BY period DESC, product`, walletID, periods)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u CreditProductUsage
			if err := rows.Scan(&u.Period, &u.Product, &u.Cents); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditUsageByProduct: %w", err)
	}
	return out, nil
}

// CreditProductUsage is one product's closed usage in one period.
type CreditProductUsage struct {
	Period  string
	Product string
	Cents   int64
}

// CreditSetCap sets a wallet's monthly spend cap and records the change
// (credit_cap_changes) with the month's pay-as-you-go spend at that moment
// in the same transaction, so the month close bills usage under the cap in
// force when it accrued (credits.BillableLimit).
func (s *Store) CreditSetCap(ctx context.Context, walletID string, cents, paygCents int64, now time.Time) error {
	if err := credits.CheckCap(cents); err != nil {
		return err
	}
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var from int64
		if err := tx.QueryRow(ctx, `SELECT cap_cents FROM credit_wallets WHERE wallet_id = $1 FOR UPDATE`, walletID).Scan(&from); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if from == cents {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE credit_wallets SET cap_cents = $2, updated_at = $3 WHERE wallet_id = $1`, walletID, cents, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO credit_cap_changes (wallet_id, from_cents, to_cents, payg_cents, at) VALUES ($1, $2, $3, $4, $5)`,
			walletID, from, cents, max(paygCents, 0), now)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditSetCap: %w", err)
	}
	return err
}

// CreditCapChanges lists a wallet's cap changes at or after since, oldest
// first.
func (s *Store) CreditCapChanges(ctx context.Context, walletID string, since time.Time) ([]credits.CapChange, error) {
	var out []credits.CapChange
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = creditCapChangesTx(ctx, tx, walletID, since)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditCapChanges: %w", err)
	}
	return out, nil
}

func creditCapChangesTx(ctx context.Context, tx pgx.Tx, walletID string, since time.Time) ([]credits.CapChange, error) {
	rows, err := tx.Query(ctx, `SELECT at, from_cents, to_cents, payg_cents FROM credit_cap_changes WHERE wallet_id = $1 AND at >= $2 ORDER BY at, id`, walletID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []credits.CapChange
	for rows.Next() {
		var c credits.CapChange
		if err := rows.Scan(&c.At, &c.From, &c.To, &c.PAYGCents); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreditAccountWallets lists the usage-credits wallets an account owns: its
// own portal wallet and every wallet bound to its identity (the account
// deletion's wallets, accountCreditWalletsSQL).
func (s *Store) CreditAccountWallets(ctx context.Context, accountID string) ([]string, error) {
	var out []string
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, accountCreditWalletsSQL+` SELECT wallet_id FROM ws ORDER BY wallet_id`, accountID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w string
			if err := rows.Scan(&w); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditAccountWallets: %w", err)
	}
	return out, nil
}

// CreditSetHold sets or clears an operator hold.
func (s *Store) CreditSetHold(ctx context.Context, walletID string, held bool, reason string, now time.Time) error {
	if !held {
		reason = ""
	}
	return s.creditUpdate(ctx, "CreditSetHold", `UPDATE credit_wallets SET held = $2, held_reason = $3, updated_at = $4 WHERE wallet_id = $1`, walletID, held, reason, now)
}

// CreditChargebackOpened records a chargeback (or its warning) on a
// transaction of a wallet and holds the wallet with reason, in one
// transaction. A transaction whose chargeback was already reversed holds
// nothing again (a redelivered or late event), and reports held false.
func (s *Store) CreditChargebackOpened(ctx context.Context, walletID, transactionID, reason string, now time.Time) (held bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO credit_chargebacks (transaction_id, wallet_id, open, updated_at)
			VALUES ($1, $2, true, $3) ON CONFLICT (transaction_id) DO NOTHING`, transactionID, walletID, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT open FROM credit_chargebacks WHERE transaction_id = $1 AND wallet_id = $2`,
			transactionID, walletID).Scan(&held); err != nil {
			return err
		}
		if !held {
			return nil
		}
		// Another hold (the operator's) keeps its reason, so a reversal
		// never lifts it (credits.LiftAfterReverse lifts only a
		// chargeback's own hold).
		_, err := tx.Exec(ctx, `UPDATE credit_wallets SET held = true, updated_at = $3,
			held_reason = CASE WHEN held AND held_reason NOT IN ($4, $5) THEN held_reason ELSE $2 END
			WHERE wallet_id = $1`, walletID, reason, now, credits.HoldChargedBack, credits.HoldChargebackOpened)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditChargebackOpened: %w", err)
	}
	return held, nil
}

// CreditChargebackReversed marks a transaction's chargeback reversed (final)
// and lifts the wallet's hold when credits.LiftAfterReverse says so, in one
// transaction; lifted reports it did.
func (s *Store) CreditChargebackReversed(ctx context.Context, walletID, transactionID string, now time.Time) (lifted bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO credit_chargebacks (transaction_id, wallet_id, open, updated_at)
			VALUES ($1, $2, false, $3) ON CONFLICT (transaction_id) DO UPDATE SET open = false, updated_at = $3
			WHERE credit_chargebacks.wallet_id = $2`, transactionID, walletID, now); err != nil {
			return err
		}
		var held bool
		var reason string
		if err := tx.QueryRow(ctx, `SELECT held, held_reason FROM credit_wallets WHERE wallet_id = $1 FOR UPDATE`, walletID).Scan(&held, &reason); err != nil {
			return err
		}
		var open int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM credit_chargebacks WHERE wallet_id = $1 AND open`, walletID).Scan(&open); err != nil {
			return err
		}
		if !credits.LiftAfterReverse(held, reason, open) {
			return nil
		}
		lifted = true
		_, err := tx.Exec(ctx, `UPDATE credit_wallets SET held = false, held_reason = '', updated_at = $2 WHERE wallet_id = $1`, walletID, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditChargebackReversed: %w", err)
	}
	return lifted, nil
}

// CreditSetPaymentFailed records whether the last monthly charge failed.
func (s *Store) CreditSetPaymentFailed(ctx context.Context, walletID string, failed bool, now time.Time) error {
	return s.creditUpdate(ctx, "CreditSetPaymentFailed", `UPDATE credit_wallets SET payment_failed = $2, updated_at = $3 WHERE wallet_id = $1`, walletID, failed, now)
}

func (s *Store) creditUpdate(ctx context.Context, op, sql string, args ...any) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.%s: %w", op, err)
	}
	return err
}

// CreditCloseRef closes a ref (an org deleted on its node). The wallet is
// closed when no open ref is left. Its claims stay. found is false for a
// ref never seen.
func (s *Store) CreditCloseRef(ctx context.Context, client, org string, now time.Time) (walletID string, found, already bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var closed *time.Time
		err := tx.QueryRow(ctx, `SELECT wallet_id, closed_at FROM credit_wallet_refs WHERE client = $1 AND org = $2 FOR UPDATE`, client, org).Scan(&walletID, &closed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if closed != nil {
			already = true
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE credit_wallet_refs SET closed_at = $3 WHERE client = $1 AND org = $2`, client, org, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE credit_wallets SET closed_at = $2, updated_at = $2 WHERE wallet_id = $1 AND closed_at IS NULL
			AND observer_account_id IS NULL
			AND NOT EXISTS (SELECT 1 FROM credit_wallet_refs WHERE wallet_id = $1 AND closed_at IS NULL)`, walletID, now)
		return err
	})
	if err != nil {
		err = fmt.Errorf("cloudserver/store.CreditCloseRef: %w", err)
	}
	return walletID, found, already, err
}

// ErrUnpaidCharge refuses a link while the ref's wallet has a monthly
// charge not paid yet (pending, or failed and waiting for a card).
var ErrUnpaidCharge = errors.New("cloudserver/store: the wallet has a monthly charge not paid yet: link it once the charge is paid or written off")

// CreditLinkRef moves a ref onto another wallet (design section 2.3): the
// old wallet's unused grant is written off and the rest of its balance is
// transferred, as credits.MergePlan says. Card claims stay where they are.
// It takes the ref's lock, then both wallets' (the lock order in
// credits_close.go), so no month close runs on either while the balance
// moves. It is refused (ErrUnpaidCharge) while the old wallet has a monthly
// charge not paid yet (round 3, item 7): the debt that charge collects
// would otherwise move as well and be charged a second time on the new
// wallet.
func (s *Store) CreditLinkRef(ctx context.Context, client, org, toWallet string, now time.Time) (credits.Merge, error) {
	var plan credits.Merge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockCreditRefTx(ctx, tx, client, org); err != nil {
			return err
		}
		var from string
		if err := tx.QueryRow(ctx, `SELECT wallet_id FROM credit_wallet_refs WHERE client = $1 AND org = $2 FOR UPDATE`, client, org).Scan(&from); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if from == toWallet {
			return nil
		}
		if err := lockCreditWalletTx(ctx, tx, from, toWallet); err != nil {
			return err
		}
		var unpaid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND status IN ('pending', 'failed'))`,
			from).Scan(&unpaid); err != nil {
			return err
		}
		if unpaid {
			return ErrUnpaidCharge
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_wallets WHERE wallet_id = $1 AND closed_at IS NULL)`, toWallet).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		sums, err := creditSumsTx(ctx, tx, from)
		if err != nil {
			return err
		}
		plan = credits.MergePlan(sums.BalanceCents, sums.GrantCents, sums.PaidCents)
		scope := from + "->" + toWallet
		rows := []struct {
			wallet string
			e      CreditEntry
		}{
			{from, CreditEntry{Kind: credits.KindWriteOff, Cents: -plan.GrantWriteOffCents, SourceRef: "writeoff:merge:" + scope, Note: "unused grant written off at a merge", CreatedAt: now}},
			{from, CreditEntry{Kind: credits.KindTransfer, Cents: -plan.TransferCents, SourceRef: "transfer:" + scope, Note: "balance moved to " + toWallet, CreatedAt: now}},
			{toWallet, CreditEntry{Kind: credits.KindTransfer, Cents: plan.TransferCents, SourceRef: "transfer:" + scope, Note: "balance moved from " + from, CreatedAt: now}},
		}
		for _, r := range rows {
			if r.e.Cents == 0 {
				continue
			}
			if _, err := creditAddTx(ctx, tx, r.wallet, r.e); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE credit_wallet_refs SET wallet_id = $3 WHERE client = $1 AND org = $2`, client, org, toWallet); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE credit_wallets SET closed_at = $2, updated_at = $2 WHERE wallet_id = $1 AND observer_account_id IS NULL
			AND NOT EXISTS (SELECT 1 FROM credit_wallet_refs WHERE wallet_id = $1)`, from, now)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrUnpaidCharge) {
		err = fmt.Errorf("cloudserver/store.CreditLinkRef: %w", err)
	}
	return plan, err
}

// CreditEvent is one feed event.
type CreditEvent struct {
	Seq  int64
	Org  string
	Type string
	At   time.Time
	Data map[string]any
}

// CreditEventOut is an event appended in the same transaction as the
// change that causes it, so a crash never leaves the change without its
// event (or the event without its change).
type CreditEventOut struct {
	// Client and Org name one ref's feed; empty, every open ref of the
	// wallet.
	Client, Org string
	Type        string
	Data        map[string]any
}

func creditEmitTx(ctx context.Context, tx pgx.Tx, walletID string, ev CreditEventOut, now time.Time) error {
	data := ev.Data
	if data == nil {
		data = map[string]any{}
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if ev.Client != "" {
		_, err = tx.Exec(ctx, `INSERT INTO credit_events (client, org, type, at, data) VALUES ($1, $2, $3, $4, $5::jsonb)`,
			ev.Client, ev.Org, ev.Type, now, string(b))
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO credit_events (client, org, type, at, data)
		SELECT client, org, $2, $3, $4::jsonb FROM credit_wallet_refs WHERE wallet_id = $1 AND closed_at IS NULL ORDER BY created_at, client, org`,
		walletID, ev.Type, now, string(b))
	return err
}

func creditEmitAllTx(ctx context.Context, tx pgx.Tx, walletID string, evs []CreditEventOut, now time.Time) error {
	for _, ev := range evs {
		if err := creditEmitTx(ctx, tx, walletID, ev, now); err != nil {
			return err
		}
	}
	return nil
}

// CreditEmit appends an event to the feed of every open ref of a wallet.
func (s *Store) CreditEmit(ctx context.Context, walletID, typ string, data map[string]any, now time.Time) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return creditEmitTx(ctx, tx, walletID, CreditEventOut{Type: typ, Data: data}, now)
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditEmit: %w", err)
	}
	return nil
}

// CreditEvents reads a client's feed after a cursor.
func (s *Store) CreditEvents(ctx context.Context, client string, after int64, limit int) ([]CreditEvent, error) {
	var out []CreditEvent
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT seq, org, type, at, data FROM credit_events WHERE client = $1 AND seq > $2 ORDER BY seq LIMIT $3`, client, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e CreditEvent
			var raw []byte
			if err := rows.Scan(&e.Seq, &e.Org, &e.Type, &e.At, &raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &e.Data); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditEvents: %w", err)
	}
	return out, nil
}

// CreditSeeNonce records a request nonce; fresh is false when the client
// already used it within the window. Nonces older than the window are
// swept on the way.
func (s *Store) CreditSeeNonce(ctx context.Context, client, nonce string, now time.Time, window time.Duration) (fresh bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM credit_upstream_nonces WHERE seen_at < $1`, now.Add(-window)); err != nil {
			return err
		}
		ct, err := tx.Exec(ctx, `INSERT INTO credit_upstream_nonces (client, nonce, seen_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, client, nonce, now)
		if err != nil {
			return err
		}
		fresh = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditSeeNonce: %w", err)
	}
	return fresh, nil
}

// CreditBindIdentity links a wallet by a verified identity (an Observer
// account id, never an email; credits.ValidIdentity). The first wallet to
// present an identity owns it; a later wallet presenting it has every one
// of its refs moved onto the owner (CreditLinkRef's merge: its unused
// grant is written off, so the free credit is given once per identity).
// A ref whose wallet has a monthly charge not paid yet is left where it is
// (CreditLinkRef refuses it) and moved by a later bind. It returns the
// identity's wallet and how many refs moved.
func (s *Store) CreditBindIdentity(ctx context.Context, walletID, identity string, now time.Time) (owner string, moved int, err error) {
	if !credits.ValidIdentity(identity) {
		return "", 0, fmt.Errorf("cloudserver/store.CreditBindIdentity: %q is not a verified identity", identity)
	}
	var refs []CreditRef
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO credit_wallet_identities (identity_key, wallet_id, bound_at) VALUES ($1,$2,$3)
			ON CONFLICT (identity_key) DO NOTHING`, identity, walletID, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT wallet_id FROM credit_wallet_identities WHERE identity_key = $1`, identity).Scan(&owner); err != nil {
			return err
		}
		if owner == walletID {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT client, org FROM credit_wallet_refs WHERE wallet_id = $1 ORDER BY created_at, client, org`, walletID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CreditRef
			if err := rows.Scan(&r.Client, &r.Org); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return "", 0, fmt.Errorf("cloudserver/store.CreditBindIdentity: %w", err)
	}
	for _, r := range refs {
		_, err := s.CreditLinkRef(ctx, r.Client, r.Org, owner, now)
		if errors.Is(err, ErrUnpaidCharge) {
			// Stays on its wallet until that charge is paid or written
			// off; the bind runs again on the next view and moves it then.
			continue
		}
		if err != nil {
			return owner, moved, err
		}
		moved++
	}
	return owner, moved, nil
}

// CreditIdentityWallet returns the wallet an identity is bound to.
func (s *Store) CreditIdentityWallet(ctx context.Context, identity string) (string, error) {
	var w string
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT wallet_id FROM credit_wallet_identities WHERE identity_key = $1`, identity).Scan(&w)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditIdentityWallet: %w", err)
	}
	return w, err
}
