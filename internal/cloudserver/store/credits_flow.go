package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
)

// credits_flow.go is the second half of the credits SQL seam: card claims,
// sign-ups, sessions, cards, usage batches, closed months, charges, the
// notice outbox and the Paddle intake markers.

// CreditClaimOwner is the owner of a card's verified month.
type CreditClaimOwner struct {
	Client   string
	Org      string
	WalletID string
}

// CreditClaimCard claims a card fingerprint's verified month for a ref's
// wallet; the first claim wins and later ones get the owner.
func (s *Store) CreditClaimCard(ctx context.Context, fingerprint, client, org, walletID string, now time.Time) (CreditClaimOwner, bool, error) {
	return s.creditClaim(ctx, fingerprint, client, org, walletID, false, now)
}

// CreditClaimImportedCard claims an imported card's fingerprint (a node's
// card brought at its switch): first wins as for any claim, but the claim
// never counts toward a Verified grant (CreditOwnsClaim).
func (s *Store) CreditClaimImportedCard(ctx context.Context, fingerprint, client, org, walletID string, now time.Time) (CreditClaimOwner, bool, error) {
	return s.creditClaim(ctx, fingerprint, client, org, walletID, true, now)
}

func (s *Store) creditClaim(ctx context.Context, fingerprint, client, org, walletID string, imported bool, now time.Time) (CreditClaimOwner, bool, error) {
	var o CreditClaimOwner
	var won bool
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `INSERT INTO credit_card_claims (fingerprint, client, org, wallet_id, claimed_at, imported) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (fingerprint) DO NOTHING`, fingerprint, client, org, walletID, now, imported)
		if err != nil {
			return err
		}
		won = ct.RowsAffected() == 1
		return tx.QueryRow(ctx, `SELECT client, org, wallet_id FROM credit_card_claims WHERE fingerprint = $1`, fingerprint).Scan(&o.Client, &o.Org, &o.WalletID)
	})
	if err != nil {
		return o, false, fmt.Errorf("cloudserver/store.CreditClaimCard: %w", err)
	}
	// A retry of the winning claim is still the win.
	return o, won || (o.Client == client && o.Org == org), nil
}

// CreditClaimImport is one claim a node held before its switch.
type CreditClaimImport struct {
	Fingerprint string
	Org         string
	ClaimedAt   time.Time
}

// CreditImportClaims records a node's claims; an existing claim is kept.
func (s *Store) CreditImportClaims(ctx context.Context, client string, claims []CreditClaimImport, now time.Time) (imported, kept int, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for _, c := range claims {
			w, _, err := creditEnsureRefTx(ctx, tx, client, c.Org, now)
			if err != nil {
				return err
			}
			at := c.ClaimedAt
			if at.IsZero() {
				at = now
			}
			ct, err := tx.Exec(ctx, `INSERT INTO credit_card_claims (fingerprint, client, org, wallet_id, claimed_at, imported) VALUES ($1,$2,$3,$4,$5,true)
				ON CONFLICT (fingerprint) DO NOTHING`, c.Fingerprint, client, c.Org, w.WalletID, at)
			if err != nil {
				return err
			}
			if ct.RowsAffected() == 1 {
				imported++
			} else {
				kept++
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("cloudserver/store.CreditImportClaims: %w", err)
	}
	return imported, kept, nil
}

// CreditOwnsClaim reports whether a wallet owns a verified-card claim of
// its own: an imported fingerprint's claim never counts, for any grant (an
// import's Verified row included): only a card verified with us does.
func (s *Store) CreditOwnsClaim(ctx context.Context, walletID string) (bool, error) {
	var ok bool
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_card_claims WHERE wallet_id = $1 AND NOT imported)`, walletID).Scan(&ok)
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditOwnsClaim: %w", err)
	}
	return ok, nil
}

// CreditAddStarter adds a Starter grant row reported by (or imported from)
// a registered node, bounded per node: under the node's advisory lock it
// counts the Starter grants of the wallets the node reaches since since,
// and at limit or past it adds nothing (over true). Any other client is not
// bounded here (limit < 0).
func (s *Store) CreditAddStarter(ctx context.Context, client, walletID string, e CreditEntry, limit int, since time.Time) (added, over bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if limit >= 0 {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('credit_starter:' || $1, 0))`, client); err != nil {
				return err
			}
			// The same grant reported again is not a new one: it answers
			// "already there", never the ceiling.
			var again bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_ledger WHERE wallet_id = $1 AND source_ref = $2)`, walletID, e.SourceRef).Scan(&again); err != nil {
				return err
			}
			if again {
				return nil
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM credit_ledger l
				WHERE l.kind = 'grant' AND starts_with(l.source_ref, 'grant:starter:') AND l.created_at >= $2
				  AND l.wallet_id IN (SELECT wallet_id FROM credit_wallet_refs WHERE client = $1)`, client, since).Scan(&n); err != nil {
				return err
			}
			if n >= limit {
				over = true
				return nil
			}
		}
		var err error
		added, err = creditAddTx(ctx, tx, walletID, e)
		return err
	})
	if err != nil {
		return false, false, fmt.Errorf("cloudserver/store.CreditAddStarter: %w", err)
	}
	return added, over, nil
}

// CreditImportCentsOfClient sums the paid credit a client imported, over
// all its wallets (import rows carry the client in their ref).
func (s *Store) CreditImportCentsOfClient(ctx context.Context, client string) (int64, error) {
	var n int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(SUM(cents), 0) FROM credit_ledger WHERE kind = 'import' AND starts_with(source_ref, $1)`,
			"import:"+client+":").Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.CreditImportCentsOfClient: %w", err)
	}
	return n, nil
}

// CreditAcceptance is one accepted document version.
type CreditAcceptance struct {
	Doc        string
	Version    string
	AcceptedAt time.Time
}

// CreditSignupSignals are the sign-up signals as hashes (never the prefix
// or the browser family themselves).
type CreditSignupSignals struct {
	NetPrefixHash string
	UAFamilyHash  string
	ExpiresAt     time.Time
}

// CreditSignup records acceptances (with the signed request as evidence)
// and, when given, the signals. recorded counts new acceptances, already
// the ones seen before; signals reports new signals were kept.
func (s *Store) CreditSignup(ctx context.Context, walletID, client, org string, acc []CreditAcceptance, evidence []byte, sig *CreditSignupSignals, now time.Time) (recorded, already int, signals bool, err error) {
	if !json.Valid(evidence) {
		return 0, 0, false, errors.New("cloudserver/store.CreditSignup: evidence is not JSON")
	}
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for _, a := range acc {
			ct, err := tx.Exec(ctx, `INSERT INTO credit_signups (wallet_id, doc, version, accepted_at, client, org, evidence, recorded_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8) ON CONFLICT DO NOTHING`, walletID, a.Doc, a.Version, a.AcceptedAt, client, org, string(evidence), now)
			if err != nil {
				return err
			}
			if ct.RowsAffected() == 1 {
				recorded++
			} else {
				already++
			}
		}
		if sig == nil {
			return nil
		}
		ct, err := tx.Exec(ctx, `INSERT INTO credit_signup_signals (wallet_id, net_prefix_hash, ua_family_hash, recorded_at, expires_at)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, walletID, sig.NetPrefixHash, sig.UAFamilyHash, now, sig.ExpiresAt)
		if err != nil {
			return err
		}
		signals = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return 0, 0, false, fmt.Errorf("cloudserver/store.CreditSignup: %w", err)
	}
	return recorded, already, signals, nil
}

// CreditSession is a card or top-up session.
type CreditSession struct {
	SessionID   string
	WalletID    string
	Client      string
	Org         string
	Purpose     string
	AmountCents int64
	ReturnURL   string
	Provider    string
	ProviderRef string
	TestCard    string
	Status      string
	CreatedAt   time.Time
}

// CreditCreateSession records a new session.
func (s *Store) CreditCreateSession(ctx context.Context, c CreditSession) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO credit_sessions (session_id, wallet_id, client, org, purpose, amount_cents, return_url, provider,
			provider_ref, test_card, status, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11)`,
			c.SessionID, c.WalletID, c.Client, c.Org, c.Purpose, c.AmountCents, c.ReturnURL, c.Provider, c.ProviderRef, c.TestCard, c.CreatedAt)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditCreateSession: %w", err)
	}
	return nil
}

// CreditSessionByID returns a session.
func (s *Store) CreditSessionByID(ctx context.Context, id string) (CreditSession, error) {
	return s.creditSessionWhere(ctx, `session_id = $1`, id)
}

// CreditSessionByProviderRef returns a session by its provider's id (a
// Paddle transaction id).
func (s *Store) CreditSessionByProviderRef(ctx context.Context, provider, ref string) (CreditSession, error) {
	return s.creditSessionWhere(ctx, `provider = $1 AND provider_ref = $2 AND provider_ref <> ''`, provider, ref)
}

func (s *Store) creditSessionWhere(ctx context.Context, where string, args ...any) (CreditSession, error) {
	var c CreditSession
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT session_id, wallet_id, client, org, purpose, amount_cents, return_url, provider, provider_ref,
			test_card, status, created_at FROM credit_sessions WHERE `+where, args...).Scan(&c.SessionID, &c.WalletID, &c.Client, &c.Org,
			&c.Purpose, &c.AmountCents, &c.ReturnURL, &c.Provider, &c.ProviderRef, &c.TestCard, &c.Status, &c.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditSession: %w", err)
	}
	return c, err
}

// CreditSetSessionProviderRef records the provider's id of a session.
func (s *Store) CreditSetSessionProviderRef(ctx context.Context, id, ref string) error {
	return s.creditUpdate(ctx, "CreditSetSessionProviderRef", `UPDATE credit_sessions SET provider_ref = $2 WHERE session_id = $1`, id, ref)
}

// CreditCompleteSession marks a session completed; first is false when it
// already was (so its effects are applied once).
func (s *Store) CreditCompleteSession(ctx context.Context, id string, now time.Time) (first bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE credit_sessions SET status = 'completed', completed_at = $2 WHERE session_id = $1 AND status = 'open'`, id, now)
		if err != nil {
			return err
		}
		first = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditCompleteSession: %w", err)
	}
	return first, nil
}

// CreditCard is a wallet's card on file.
type CreditCard struct {
	WalletID             string
	Provider             string
	Chargeable           bool
	PM                   string
	Brand                string
	Last4                string
	Exp                  string
	Fingerprint          string
	FingerprintKind      string
	CheckRef             string
	TestCard             bool
	PaddleCustomerID     string
	PaddleSubscriptionID string
	SavedAt              time.Time
	Removed              bool
}

// CreditSaveCard saves (or replaces) a wallet's card on file, with its
// events in the same transaction.
func (s *Store) CreditSaveCard(ctx context.Context, c CreditCard, evs ...CreditEventOut) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO credit_cards (wallet_id, provider, chargeable, pm, brand, last4, exp, fingerprint, fingerprint_kind,
			check_ref, test_card, paddle_customer_id, paddle_subscription_id, saved_at, removed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NULL)
			ON CONFLICT (wallet_id) DO UPDATE SET provider = EXCLUDED.provider, chargeable = EXCLUDED.chargeable, pm = EXCLUDED.pm,
				brand = EXCLUDED.brand, last4 = EXCLUDED.last4, exp = EXCLUDED.exp, fingerprint = EXCLUDED.fingerprint,
				fingerprint_kind = EXCLUDED.fingerprint_kind, check_ref = EXCLUDED.check_ref, test_card = EXCLUDED.test_card,
				paddle_customer_id = EXCLUDED.paddle_customer_id, paddle_subscription_id = EXCLUDED.paddle_subscription_id,
				saved_at = EXCLUDED.saved_at, removed_at = NULL`,
			c.WalletID, c.Provider, c.Chargeable, c.PM, c.Brand, c.Last4, c.Exp, c.Fingerprint, c.FingerprintKind, c.CheckRef, c.TestCard,
			nullIfEmpty(c.PaddleCustomerID), nullIfEmpty(c.PaddleSubscriptionID), c.SavedAt)
		if err != nil {
			return err
		}
		if c.Chargeable {
			if _, err := tx.Exec(ctx, `UPDATE credit_wallets SET card_since = $2 WHERE wallet_id = $1 AND card_since IS NULL`, c.WalletID, c.SavedAt); err != nil {
				return err
			}
		}
		return creditEmitAllTx(ctx, tx, c.WalletID, evs, c.SavedAt)
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditSaveCard: %w", err)
	}
	return nil
}

//nolint:gosec // G101: a column list, not a credential
const creditCardCols = `wallet_id, provider, chargeable, pm, brand, last4, exp, fingerprint, fingerprint_kind, check_ref, test_card,
	COALESCE(paddle_customer_id, ''), COALESCE(paddle_subscription_id, ''), saved_at, removed_at IS NOT NULL`

func (s *Store) creditCardWhere(ctx context.Context, where string, arg string) (CreditCard, error) {
	var c CreditCard
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = creditCardWhereTx(ctx, tx, where, arg)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditCard: %w", err)
	}
	return c, err
}

func creditCardWhereTx(ctx context.Context, tx pgx.Tx, where string, arg string) (CreditCard, error) {
	var c CreditCard
	err := tx.QueryRow(ctx, `SELECT `+creditCardCols+` FROM credit_cards WHERE `+where, arg).Scan(&c.WalletID, &c.Provider, &c.Chargeable,
		&c.PM, &c.Brand, &c.Last4, &c.Exp, &c.Fingerprint, &c.FingerprintKind, &c.CheckRef, &c.TestCard, &c.PaddleCustomerID,
		&c.PaddleSubscriptionID, &c.SavedAt, &c.Removed)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// CreditCardOf returns a wallet's card (ErrNotFound when none was saved;
// a removed card comes back with Removed set).
func (s *Store) CreditCardOf(ctx context.Context, walletID string) (CreditCard, error) {
	return s.creditCardWhere(ctx, `wallet_id = $1`, walletID)
}

// CreditCardBySubscription returns the card whose Paddle Usage account
// subscription this is.
func (s *Store) CreditCardBySubscription(ctx context.Context, subscriptionID string) (CreditCard, error) {
	return s.creditCardWhere(ctx, `paddle_subscription_id = $1`, subscriptionID)
}

// CreditRemoveCard marks a wallet's card removed (not chargeable).
func (s *Store) CreditRemoveCard(ctx context.Context, walletID string, now time.Time) error {
	return s.creditUpdate(ctx, "CreditRemoveCard", `UPDATE credit_cards SET removed_at = $2, chargeable = false WHERE wallet_id = $1 AND removed_at IS NULL`, walletID, now)
}

// lockCreditRefTx takes a (client, org) ref's lock for the rest of the
// transaction: the one key every writer of the ref's wallet, usage and
// invoices takes (opening the ref, a usage batch, the month close).
func lockCreditRefTx(ctx context.Context, tx pgx.Tx, client, org string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('credit_ref:' || $1 || '/' || $2))`, client, org)
	return err
}

// CreditUsageRecord is one usage record of a batch.
type CreditUsageRecord struct {
	Org                 string
	WindowStart         time.Time
	Minutes             int
	Tier                string
	VCPUSeconds         float64
	GiBSeconds          float64
	HibernateGiBSeconds float64
	SuspendGiBSeconds   float64
}

// CreditUsageBatch takes a client's numbered usage batch as the contract
// says (credits.SeqDecide): accepted once, a duplicate after, refused out
// of order. Records of an org the client has no ref for open one.
func (s *Store) CreditUsageBatch(ctx context.Context, client string, seq int64, bodyHash string, recs []CreditUsageRecord, now time.Time) (credits.SeqOutcome, *credits.Refusal, int64, error) {
	var out credits.SeqOutcome
	var ref *credits.Refusal
	var expect int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('credit_usage:' || $1))`, client); err != nil {
			return err
		}
		// Each ref the batch writes is locked as the month close locks it,
		// before the batch reads which months are closed: a close and a
		// batch of the same ref run one after the other, so a record never
		// lands in a month whose invoice already summed it (it goes to the
		// next month not closed). Sorted, so two batches never deadlock.
		orgs := make([]string, 0, len(recs))
		for _, r := range recs {
			orgs = append(orgs, r.Org)
		}
		slices.Sort(orgs)
		for _, org := range slices.Compact(orgs) {
			if err := lockCreditRefTx(ctx, tx, client, org); err != nil {
				return err
			}
		}
		var last int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM credit_usage_batches WHERE client = $1`, client).Scan(&last); err != nil {
			return err
		}
		var kept string
		if seq <= last {
			if err := tx.QueryRow(ctx, `SELECT body_sha256 FROM credit_usage_batches WHERE client = $1 AND seq = $2`, client, seq).Scan(&kept); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		out, ref = credits.SeqDecide(seq, last, kept, bodyHash)
		expect = last + 1
		if out != credits.SeqAccept {
			return nil
		}
		expect = seq + 1
		if _, err := tx.Exec(ctx, `INSERT INTO credit_usage_batches (client, seq, body_sha256, received_at) VALUES ($1,$2,$3,$4)`, client, seq, bodyHash, now); err != nil {
			return err
		}
		for _, r := range recs {
			if _, _, err := creditEnsureRefTx(ctx, tx, client, r.Org, now); err != nil {
				return err
			}
			// A month the ref already closed is billed in the next one
			// not closed (credits.BillingPeriod), never dropped.
			var qerr error
			period := credits.BillingPeriod(r.WindowStart, credits.PeriodOf(now), func(p string) bool {
				var closed bool
				if qerr == nil {
					qerr = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_invoices WHERE client = $1 AND org = $2 AND period = $3)`,
						client, r.Org, p).Scan(&closed)
				}
				return closed
			})
			if qerr != nil {
				return qerr
			}
			if _, err := tx.Exec(ctx, `INSERT INTO credit_usage (client, org, batch_seq, window_start, minutes, tier, period, vcpu_seconds,
				gib_seconds, hibernate_gib_seconds, suspend_gib_seconds) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				client, r.Org, seq, r.WindowStart, r.Minutes, r.Tier, period, r.VCPUSeconds, r.GiBSeconds,
				r.HibernateGiBSeconds, r.SuspendGiBSeconds); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return credits.SeqBad, nil, 0, fmt.Errorf("cloudserver/store.CreditUsageBatch: %w", err)
	}
	return out, ref, expect, nil
}

// CreditRefPeriodUsage is one ref's metered seconds in one month.
type CreditRefPeriodUsage struct {
	Client string
	Org    string
	Period string
	Usage  credits.Usage
}

// CreditOpenUsage lists a wallet's metered usage of every month not closed
// yet for its ref (no invoice), per ref and month.
func (s *Store) CreditOpenUsage(ctx context.Context, walletID string) ([]CreditRefPeriodUsage, error) {
	var out []CreditRefPeriodUsage
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.client, u.org, u.period, SUM(u.vcpu_seconds), SUM(u.gib_seconds), SUM(u.hibernate_gib_seconds),
				SUM(u.suspend_gib_seconds)
			FROM credit_usage u JOIN credit_wallet_refs r ON r.client = u.client AND r.org = u.org
			WHERE r.wallet_id = $1 AND NOT EXISTS (SELECT 1 FROM credit_invoices i WHERE i.client = u.client AND i.org = u.org AND i.period = u.period)
			GROUP BY u.client, u.org, u.period ORDER BY u.period, u.client, u.org`, walletID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CreditRefPeriodUsage
			if err := rows.Scan(&r.Client, &r.Org, &r.Period, &r.Usage.VCPUSeconds, &r.Usage.GiBSeconds, &r.Usage.HibernateGiBSeconds, &r.Usage.SuspendGiBSeconds); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditOpenUsage: %w", err)
	}
	return out, nil
}

// CreditInvoice is a ref's closed month.
type CreditInvoice struct {
	InvoiceID          string
	Client             string
	Org                string
	WalletID           string
	Period             string
	UsageCents         int64
	CreditAppliedCents int64
	BilledCents        int64
	ForgivenCents      int64
	BusyCPUSeconds     float64
	ExtraCommands      float64
	CommandFeePer1000  float64
	NodeBilledCents    int64
	Status             string
	Provider           string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

//nolint:gosec // G101: a column list, not a credential
const creditInvoiceCols = `invoice_id, client, org, wallet_id, period, usage_cents, credit_applied_cents, billed_cents, forgiven_cents,
	busy_cpu_seconds, extra_commands, command_fee_per_1000, node_billed_cents, status, provider, created_at, updated_at`

func scanCreditInvoice(row pgx.Row) (CreditInvoice, error) {
	var i CreditInvoice
	err := row.Scan(&i.InvoiceID, &i.Client, &i.Org, &i.WalletID, &i.Period, &i.UsageCents, &i.CreditAppliedCents, &i.BilledCents,
		&i.ForgivenCents, &i.BusyCPUSeconds, &i.ExtraCommands, &i.CommandFeePer1000, &i.NodeBilledCents, &i.Status, &i.Provider,
		&i.CreatedAt, &i.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// CreditCloseInput is a ref's month to close.
type CreditCloseInput struct {
	Client            string
	Org               string
	Period            string
	BusyCPUSeconds    float64
	ExtraCommands     float64
	CommandFeePer1000 float64
	NodeBilledCents   int64
	Rates             credits.Rates
	Provider          string
}

// CreditCloseMonth closes a ref's month once: it rates the month's metered
// seconds with what the node sent (credits.PriceMonth), writes one usage
// row per product, splits the cost (credits.SplitCost: credit first, then
// billed to the card on file, else forgiven by a write-off) and records the
// invoice. A second close returns the first one (already true).
func (s *Store) CreditCloseMonth(ctx context.Context, in CreditCloseInput, now time.Time) (inv CreditInvoice, already bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockCreditRefTx(ctx, tx, in.Client, in.Org); err != nil {
			return err
		}
		inv, err = scanCreditInvoice(tx.QueryRow(ctx, `SELECT `+creditInvoiceCols+` FROM credit_invoices WHERE client = $1 AND org = $2 AND period = $3`,
			in.Client, in.Org, in.Period))
		if err == nil {
			already = true
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		w, _, err := creditEnsureRefTx(ctx, tx, in.Client, in.Org, now)
		if err != nil {
			return err
		}
		var u credits.Usage
		if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(vcpu_seconds),0), COALESCE(SUM(gib_seconds),0), COALESCE(SUM(hibernate_gib_seconds),0),
			COALESCE(SUM(suspend_gib_seconds),0) FROM credit_usage WHERE client = $1 AND org = $2 AND period = $3`, in.Client, in.Org, in.Period).
			Scan(&u.VCPUSeconds, &u.GiBSeconds, &u.HibernateGiBSeconds, &u.SuspendGiBSeconds); err != nil {
			return err
		}
		u.BusyCPUSeconds, u.ExtraCommands = in.BusyCPUSeconds, in.ExtraCommands
		rates := in.Rates
		rates.CommandFeePer1000USD = in.CommandFeePer1000
		charge := credits.PriceMonth(u, rates)
		sums, err := creditSumsTx(ctx, tx, w.WalletID)
		if err != nil {
			return err
		}
		_, end, err := credits.PeriodBounds(in.Period)
		if err != nil {
			return err
		}
		chargeable, err := creditOwedTx(ctx, tx, w.WalletID, end)
		if err != nil {
			return err
		}
		split := credits.SplitCost(charge.Total(), sums.BalanceCents, chargeable)
		ref := in.Client + "/" + in.Org + "/" + in.Period
		by := charge.ByProduct()
		for _, p := range credits.Products {
			if by[p.Product] == 0 {
				continue
			}
			if _, err := creditAddTx(ctx, tx, w.WalletID, CreditEntry{
				Kind: credits.KindUsage, Product: string(p.Product), Cents: -by[p.Product],
				SourceRef: "usage:" + string(p.Product) + ":" + ref, Period: in.Period, Note: p.Label, CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		if split.ForgivenCents > 0 {
			if _, err := creditAddTx(ctx, tx, w.WalletID, CreditEntry{
				Kind: credits.KindWriteOff, Cents: split.ForgivenCents,
				SourceRef: "writeoff:nocard:" + ref, Period: in.Period, Note: "usage past the credit with no card on file: not billed", CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		status := "paid"
		if split.BilledCents > 0 {
			status = "open"
		}
		inv = CreditInvoice{
			InvoiceID: NewCreditID("inv_"), Client: in.Client, Org: in.Org, WalletID: w.WalletID, Period: in.Period,
			UsageCents: split.UsageCents, CreditAppliedCents: split.CreditCents, BilledCents: split.BilledCents, ForgivenCents: split.ForgivenCents,
			BusyCPUSeconds: in.BusyCPUSeconds, ExtraCommands: in.ExtraCommands, CommandFeePer1000: in.CommandFeePer1000,
			NodeBilledCents: in.NodeBilledCents, Status: status, Provider: in.Provider, CreatedAt: now, UpdatedAt: now,
		}
		_, err = tx.Exec(ctx, `INSERT INTO credit_invoices (`+creditInvoiceCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			inv.InvoiceID, inv.Client, inv.Org, inv.WalletID, inv.Period, inv.UsageCents, inv.CreditAppliedCents, inv.BilledCents, inv.ForgivenCents,
			inv.BusyCPUSeconds, inv.ExtraCommands, inv.CommandFeePer1000, inv.NodeBilledCents, inv.Status, inv.Provider, inv.CreatedAt, inv.UpdatedAt)
		return err
	})
	if err != nil {
		return inv, false, fmt.Errorf("cloudserver/store.CreditCloseMonth: %w", err)
	}
	return inv, already, nil
}

// CreditWriteOffMonth adds a wallet's month write-off row (e.Period set)
// and, when the row is new, takes the same amount off the month's invoices'
// billed amounts onto their not-billed (forgiven) amounts
// (credits.SpreadNotBilled), in one transaction: an invoice never shows as
// billed what the wallet close did not charge. An invoice left with nothing
// billed is settled (paid: nothing is owed on it).
func (s *Store) CreditWriteOffMonth(ctx context.Context, walletID string, e CreditEntry, now time.Time) (added bool, err error) {
	if e.Period == "" {
		return false, errors.New("cloudserver/store.CreditWriteOffMonth: a period is required")
	}
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		added, err = creditWriteOffMonthTx(ctx, tx, walletID, e, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditWriteOffMonth: %w", err)
	}
	return added, nil
}

// creditWriteOffMonthTx is CreditWriteOffMonth inside the caller's
// transaction.
func creditWriteOffMonthTx(ctx context.Context, tx pgx.Tx, walletID string, e CreditEntry, now time.Time) (bool, error) {
	added, err := creditAddTx(ctx, tx, walletID, e)
	if err != nil || !added {
		return added, err
	}
	rows, err := tx.Query(ctx, `SELECT invoice_id, billed_cents FROM credit_invoices WHERE wallet_id = $1 AND period = $2 AND billed_cents > 0
		ORDER BY created_at, invoice_id FOR UPDATE`, walletID, e.Period)
	if err != nil {
		return true, err
	}
	var ids []string
	var billed []int64
	for rows.Next() {
		var id string
		var b int64
		if err := rows.Scan(&id, &b); err != nil {
			rows.Close()
			return true, err
		}
		ids, billed = append(ids, id), append(billed, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return true, err
	}
	for i, cut := range credits.SpreadNotBilled(billed, e.Cents) {
		if cut == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE credit_invoices SET billed_cents = billed_cents - $2, forgiven_cents = forgiven_cents + $2,
			status = CASE WHEN billed_cents - $2 = 0 THEN 'paid' ELSE status END, updated_at = $3 WHERE invoice_id = $1`,
			ids[i], cut, now); err != nil {
			return true, err
		}
	}
	return true, nil
}

// creditOwedTx reports a month (ending at end) whose cost past the credit
// is owed rather than forgiven: a chargeable card on file now, or one on
// file at any time before the month ended (card_since).
func creditOwedTx(ctx context.Context, tx pgx.Tx, walletID string, end time.Time) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_cards WHERE wallet_id = $1 AND chargeable AND removed_at IS NULL)
		OR EXISTS (SELECT 1 FROM credit_wallets WHERE wallet_id = $1 AND card_since < $2)`, walletID, end).Scan(&ok)
	return ok, err
}

// CreditInvoicesOf lists a wallet's closed months, newest first.
func (s *Store) CreditInvoicesOf(ctx context.Context, walletID string, limit int) ([]CreditInvoice, error) {
	var out []CreditInvoice
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+creditInvoiceCols+` FROM credit_invoices WHERE wallet_id = $1 ORDER BY period DESC, created_at DESC LIMIT $2`, walletID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			i, err := scanCreditInvoice(rows)
			if err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditInvoicesOf: %w", err)
	}
	return out, nil
}

// CreditSetInvoicesStatus sets the status of a wallet's open invoices of a
// period (the monthly charge was paid or failed). It returns the invoices
// it changed.
func (s *Store) CreditSetInvoicesStatus(ctx context.Context, walletID, period, status string, now time.Time) ([]CreditInvoice, error) {
	var out []CreditInvoice
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = creditSetInvoicesStatusTx(ctx, tx, walletID, period, status, now)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditSetInvoicesStatus: %w", err)
	}
	return out, nil
}

func creditSetInvoicesStatusTx(ctx context.Context, tx pgx.Tx, walletID, period, status string, now time.Time) ([]CreditInvoice, error) {
	rows, err := tx.Query(ctx, `UPDATE credit_invoices SET status = $3, updated_at = $4
		WHERE wallet_id = $1 AND period = $2 AND billed_cents > 0 AND status <> $3 AND status <> 'paid' RETURNING `+creditInvoiceCols, walletID, period, status, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CreditInvoice
	for rows.Next() {
		i, err := scanCreditInvoice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// CreditCharge is a charge to a card on file.
type CreditCharge struct {
	ChargeID    string
	WalletID    string
	Kind        string
	Ref         string
	Cents       int64
	Status      string
	Provider    string
	ProviderRef string
	// SendState is where the request to the provider stands
	// (credits.SendState); SendError is the provider's last refusal.
	SendState    string
	SendError    string
	SendAttempts int
	// PriorProviderRefs are the transactions it was sent as before it was
	// reopened on a replaced card.
	PriorProviderRefs []string
	// SubscriptionID is the provider subscription it was last sent to.
	SubscriptionID string
	// OrphanedAt is when the account deletion that removed the card it was
	// owed by committed (nil: never): it is never sent again, and is
	// written off once it fails or waits for a resend.
	OrphanedAt *time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

//nolint:gosec // G101: a column list, not a credential
const creditChargeCols = `charge_id, wallet_id, kind, ref, cents, status, provider, provider_ref, send_state, send_error, send_attempts, prior_provider_refs, subscription_id, orphaned_at, created_at, updated_at`

func scanCreditCharge(row pgx.Row) (CreditCharge, error) {
	var c CreditCharge
	err := row.Scan(&c.ChargeID, &c.WalletID, &c.Kind, &c.Ref, &c.Cents, &c.Status, &c.Provider, &c.ProviderRef,
		&c.SendState, &c.SendError, &c.SendAttempts, &c.PriorProviderRefs, &c.SubscriptionID, &c.OrphanedAt, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// CreditOpenCharge records a pending charge once per (wallet, kind, ref);
// a second call returns the first one (existing true), so a charge is
// never sent twice.
func (s *Store) CreditOpenCharge(ctx context.Context, c CreditCharge) (CreditCharge, bool, error) {
	var out CreditCharge
	var existing bool
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `INSERT INTO credit_charges (charge_id, wallet_id, kind, ref, cents, status, provider, provider_ref, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,'pending',$6,'',$7,$7) ON CONFLICT (wallet_id, kind, ref) DO NOTHING`,
			NewCreditID("chg_"), c.WalletID, c.Kind, c.Ref, c.Cents, c.Provider, c.CreatedAt)
		if err != nil {
			return err
		}
		existing = ct.RowsAffected() == 0
		out, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE wallet_id = $1 AND kind = $2 AND ref = $3`,
			c.WalletID, c.Kind, c.Ref))
		return err
	})
	if err != nil {
		return out, false, fmt.Errorf("cloudserver/store.CreditOpenCharge: %w", err)
	}
	return out, existing, nil
}

// CreditSettleCharge records a charge's outcome and everything that
// follows from it in one transaction, so a crash leaves all or none:
//   - paid is terminal: a charge already paid is never moved again (a late
//     payment_failed, a redelivery), and changed is false;
//   - a paid charge adds its ledger row (payment for a monthly charge,
//     topup for an auto top-up) once;
//   - a monthly charge's invoices of its month take its status (with an
//     invoice event to each invoice's ref), and the wallet's payment_failed
//     is recomputed from every monthly charge it holds (set while any is
//     failed, cleared when none is);
//   - the wallet's refs are told its entitlement changed.
//
// changed is false when the charge already had this status.
func (s *Store) CreditSettleCharge(ctx context.Context, chargeID, status, providerRef string, now time.Time) (c CreditCharge, changed bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		c, changed, err = creditSettleChargeTx(ctx, tx, chargeID, status, providerRef, now)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditSettleCharge: %w", err)
	}
	return c, changed, err
}

// CreditChargeDeclined records a send the card declined
// (credits.SendDeclined): the request was answered (send state sent, the
// provider's error kept) and the charge fails, final, exactly as its
// payment_failed webhook would settle it (CreditSettleCharge): a monthly
// charge sets payment_failed, an auto top-up turns auto top-up off.
func (s *Store) CreditChargeDeclined(ctx context.Context, chargeID, sendErr string, now time.Time) (c CreditCharge, err error) {
	if len(sendErr) > 500 {
		sendErr = sendErr[:500]
	}
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE credit_charges SET send_state = 'sent', send_error = $2, send_attempts = send_attempts + 1, updated_at = $3
			WHERE charge_id = $1 AND status = 'pending'`, chargeID, sendErr, now); err != nil {
			return err
		}
		c, _, err = creditSettleChargeTx(ctx, tx, chargeID, "failed", "", now)
		return err
	})
	if err != nil {
		err = fmt.Errorf("cloudserver/store.CreditChargeDeclined: %w", err)
	}
	return c, err
}

// CreditWriteOffCharge forgives a charge that definitely failed and can
// never be sent again (a charge orphaned by an account deletion; an auto
// top-up refused past the cap at a resend): the charge moves to written_off
// and, for a monthly charge, its amount is written off the wallet like a
// month's (credits.SpreadNotBilled onto the month's invoices), in one
// transaction. An auto top-up adds no ledger row. written false means the
// charge is paid, already written off, or not found.
func (s *Store) CreditWriteOffCharge(ctx context.Context, chargeID, note string, now time.Time) (written bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		written, err = creditWriteOffChargeTx(ctx, tx, chargeID, note, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditWriteOffCharge: %w", err)
	}
	return written, nil
}

// creditWriteOffChargeTx is CreditWriteOffCharge in the caller's
// transaction.
func creditWriteOffChargeTx(ctx context.Context, tx pgx.Tx, chargeID, note string, now time.Time) (bool, error) {
	c, err := scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE charge_id = $1 FOR UPDATE`, chargeID))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.Status != "pending" && c.Status != "failed" {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE credit_charges SET status = 'written_off', updated_at = $2 WHERE charge_id = $1`, chargeID, now); err != nil {
		return false, err
	}
	if c.Kind == "monthly" {
		// A month's charge collects a debt: forgiving it writes the debt
		// off. An auto top-up never was a debt (round 3, item 9): nothing
		// was charged and nothing credited, so it is written off with no
		// ledger row.
		e := CreditEntry{Kind: credits.KindWriteOff, Cents: c.Cents, SourceRef: "writeoff:charge:" + c.ChargeID, Period: c.Ref, Note: note, CreatedAt: now}
		if _, err := creditWriteOffMonthTx(ctx, tx, c.WalletID, e, now); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE credit_wallets SET updated_at = $2, payment_failed = EXISTS (
		SELECT 1 FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'failed') WHERE wallet_id = $1`, c.WalletID, now); err != nil {
		return false, err
	}
	return true, creditEmitTx(ctx, tx, c.WalletID, CreditEventOut{Type: "entitlement.changed"}, now)
}

// CreditSetAutoTopUpOff turns a wallet's auto top-up off with a reason, or
// on with "" (the customer turned it on again, or changed the card).
// changed is false when it already was.
func (s *Store) CreditSetAutoTopUpOff(ctx context.Context, walletID, reason string, now time.Time) (changed bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE credit_wallets SET auto_topup_off = $2, updated_at = $3 WHERE wallet_id = $1 AND auto_topup_off <> $2`, walletID, reason, now)
		if err != nil || ct.RowsAffected() == 0 {
			return err
		}
		changed = true
		return creditEmitTx(ctx, tx, walletID, CreditEventOut{Type: "entitlement.changed"}, now)
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditSetAutoTopUpOff: %w", err)
	}
	return changed, nil
}

func creditSettleChargeTx(ctx context.Context, tx pgx.Tx, chargeID, status, providerRef string, now time.Time) (c CreditCharge, changed bool, err error) {
	prev, err := scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE charge_id = $1 FOR UPDATE`, chargeID))
	if err != nil {
		return c, false, err
	}
	if prev.Status == "paid" || prev.Status == status || (prev.Status == "written_off" && status != "paid") {
		return prev, false, nil
	}
	c, err = scanCreditCharge(tx.QueryRow(ctx, `UPDATE credit_charges SET status = $2, provider_ref = CASE WHEN $3 = '' THEN provider_ref ELSE $3 END,
		updated_at = $4 WHERE charge_id = $1 RETURNING `+creditChargeCols, chargeID, status, providerRef, now))
	if err != nil {
		return c, false, err
	}
	if status == "failed" && c.Kind == "auto_topup" {
		// A declined auto top-up is final for that charge and turns auto
		// top-up off until the customer turns it on again or changes the
		// card (it is never reopened on a new card).
		if _, err := tx.Exec(ctx, `UPDATE credit_wallets SET auto_topup_off = $2, updated_at = $3 WHERE wallet_id = $1`,
			c.WalletID, credits.AutoTopUpOffDeclined, now); err != nil {
			return c, true, err
		}
	}
	if status == "paid" {
		e := CreditEntry{Cents: c.Cents, CreatedAt: now}
		switch c.Kind {
		case "monthly":
			e.Kind, e.SourceRef, e.Period, e.Note = credits.KindPayment, "payment:monthly:"+c.Ref, c.Ref, "pay-as-you-go for "+c.Ref
		default:
			e.Kind, e.SourceRef, e.Note = credits.KindTopUp, "topup:auto:"+c.Ref, "auto top-up"
		}
		if _, err := creditAddTx(ctx, tx, c.WalletID, e); err != nil {
			return c, true, err
		}
		if prev.Status == "written_off" && c.Kind == "monthly" {
			// Paid after all: the write-off it had is taken back, so the
			// wallet ends as for any paid charge. (An auto top-up's
			// write-off had no ledger row: its top-up row is all it adds.)
			if _, err := creditAddTx(ctx, tx, c.WalletID, CreditEntry{
				Kind: credits.KindWriteOff, Cents: -c.Cents, SourceRef: "writeoff:charge:" + c.ChargeID + ":paid",
				Period: e.Period, Note: "the written-off charge was paid after all", CreatedAt: now,
			}); err != nil {
				return c, true, err
			}
		}
	}
	if c.Kind == "monthly" {
		if _, err := tx.Exec(ctx, `UPDATE credit_wallets SET updated_at = $2, payment_failed = EXISTS (
			SELECT 1 FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'failed') WHERE wallet_id = $1`, c.WalletID, now); err != nil {
			return c, true, err
		}
		invs, err := creditSetInvoicesStatusTx(ctx, tx, c.WalletID, c.Ref, status, now)
		if err != nil {
			return c, true, err
		}
		for _, inv := range invs {
			if err := creditEmitTx(ctx, tx, c.WalletID, CreditEventOut{Client: inv.Client, Org: inv.Org, Type: "invoice", Data: map[string]any{
				"id": inv.InvoiceID, "period": inv.Period, "status": inv.Status, "billedCents": inv.BilledCents,
			}}, now); err != nil {
				return c, true, err
			}
		}
	}
	return c, true, creditEmitTx(ctx, tx, c.WalletID, CreditEventOut{Type: "entitlement.changed"}, now)
}

// CreditChargeSendResult records one attempt to send a pending charge to
// its provider: the state (credits.SendState) and, for a refusal, the
// provider's error (cut to 500 bytes). A charge no longer pending is left
// as it is (its webhook won the race).
func (s *Store) CreditChargeSendResult(ctx context.Context, chargeID, state, sendErr string, now time.Time) error {
	if len(sendErr) > 500 {
		sendErr = sendErr[:500]
	}
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE credit_charges SET send_state = $2, send_error = $3, send_attempts = send_attempts + 1, updated_at = $4
			WHERE charge_id = $1 AND status = 'pending'`, chargeID, state, sendErr, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditChargeSendResult: %w", err)
	}
	return nil
}

// CreditChargeClaimSend claims a pending charge waiting for a resend
// (retry) for one sender: it moves it to sending in one compare-and-set, so
// the retry pass and a node's repeated request never both send it. claimed
// false means another sender has it, or it is no longer waiting.
func (s *Store) CreditChargeClaimSend(ctx context.Context, chargeID string, now time.Time) (claimed bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE credit_charges SET send_state = 'sending', updated_at = $2
			WHERE charge_id = $1 AND status = 'pending' AND send_state = 'retry' AND orphaned_at IS NULL`, chargeID, now)
		if err != nil {
			return err
		}
		claimed = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditChargeClaimSend: %w", err)
	}
	return claimed, nil
}

// CreditChargeSentTo records the provider subscription a pending charge is
// being sent to, before the request is made.
func (s *Store) CreditChargeSentTo(ctx context.Context, chargeID, subscriptionID string, now time.Time) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE credit_charges SET subscription_id = $2, updated_at = $3
			WHERE charge_id = $1 AND status = 'pending'`, chargeID, subscriptionID, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditChargeSentTo: %w", err)
	}
	return nil
}

// CreditChargeMarkRetry moves a pending charge whose send ended without a
// clear answer (unknown, or cut off while sending) to retry: the operator
// checked the provider and nothing was charged. moved false means the
// charge is not pending or not in such a state.
func (s *Store) CreditChargeMarkRetry(ctx context.Context, chargeID string, now time.Time) (moved bool, err error) {
	return s.CreditChargeResolveUnclear(ctx, chargeID, "retry", "", now)
}

// CreditChargeResolveUnclear settles where a pending charge whose send had
// no clear answer stands, once it is known (credits.Reconcile, or the
// operator): sent (with the provider's transaction id when found) or
// retry. moved false means the charge is not pending or its send is no
// longer unclear (a webhook or another pass won the race).
func (s *Store) CreditChargeResolveUnclear(ctx context.Context, chargeID, state, providerRef string, now time.Time) (moved bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE credit_charges SET send_state = $2,
			provider_ref = CASE WHEN $3 = '' THEN provider_ref ELSE $3 END, updated_at = $4
			WHERE charge_id = $1 AND status = 'pending' AND send_state IN ('unknown', 'sending')`, chargeID, state, providerRef, now)
		if err != nil {
			return err
		}
		moved = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditChargeResolveUnclear: %w", err)
	}
	return moved, nil
}

// CreditPendingCharges lists pending charges, oldest first: all of them
// (no states), or those in the given send states.
func (s *Store) CreditPendingCharges(ctx context.Context, limit int, states ...string) ([]CreditCharge, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var out []CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE status = 'pending' AND (COALESCE(cardinality($1::text[]), 0) = 0 OR send_state = ANY($1::text[]))
			ORDER BY created_at, charge_id LIMIT $2`, states, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCreditCharge(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditPendingCharges: %w", err)
	}
	return out, nil
}

// CreditRetryCharges lists, oldest first, the pending charges waiting for
// a resend (retry) that can be sent now: a Paddle charge on a wallet with
// a chargeable card on file and no hold (round 3, item 3). A charge still
// waiting for a card or for a hold to be lifted is left out, so those
// never fill the pass's page and keep a sendable charge waiting.
func (s *Store) CreditRetryCharges(ctx context.Context, limit int) ([]CreditCharge, error) {
	var out []CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+prefixCols("c.", creditChargeCols)+` FROM credit_charges c JOIN credit_wallets w ON w.wallet_id = c.wallet_id
			WHERE c.status = 'pending' AND c.send_state = 'retry' AND c.provider = 'paddle' AND NOT w.held AND c.orphaned_at IS NULL
			  AND EXISTS (SELECT 1 FROM credit_cards k WHERE k.wallet_id = c.wallet_id AND k.chargeable AND k.removed_at IS NULL)
			ORDER BY c.created_at, c.charge_id LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCreditCharge(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditRetryCharges: %w", err)
	}
	return out, nil
}

// CreditWaitingCharges lists, oldest first, a wallet's Paddle monthly
// charges waiting for a resend (pending, send state retry) that no account
// deletion orphaned, the ones the hourly retry pass would send. An account
// deletion sends them with its final charge (round 5, item 1): a charge an
// earlier, refused deletion left waiting is sent again, never forgiven by
// the next one.
func (s *Store) CreditWaitingCharges(ctx context.Context, walletID string) ([]CreditCharge, error) {
	var out []CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'pending' AND send_state = 'retry' AND provider = 'paddle'
			  AND orphaned_at IS NULL
			ORDER BY created_at, charge_id`, walletID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CreditCharge, error) { return scanCreditCharge(r) })
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditWaitingCharges: %w", err)
	}
	return out, nil
}

// CreditChargeInFlight returns the oldest of a wallet's monthly charges
// that is being sent right now (pending, send state sending, not orphaned)
// and was opened or claimed at or after since, and false when there is
// none. An account deletion refuses while one is (round 6, item 1): a
// charge another deletion or the hourly retry pass is sending would be
// orphaned and, if Paddle then refused it, written off once this deletion
// canceled the Usage subscription and committed. A charge left sending
// longer (a crash mid-send) does not block a deletion.
func (s *Store) CreditChargeInFlight(ctx context.Context, walletID string, since time.Time) (CreditCharge, bool, error) {
	var out CreditCharge
	found := false
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		c, err := scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'pending' AND send_state = 'sending'
			  AND orphaned_at IS NULL AND updated_at >= $2
			ORDER BY created_at, charge_id LIMIT 1`, walletID, since))
		if errors.Is(err, ErrNotFound) || errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out, found = c, true
		return nil
	})
	if err != nil {
		return CreditCharge{}, false, fmt.Errorf("cloudserver/store.CreditChargeInFlight: %w", err)
	}
	return out, found, nil
}

// CreditOrphanedCharges lists, oldest first, the charges that can never be
// sent or paid again (round 3, item 3; round 4, item 3): failed, or
// pending waiting for a resend (retry), that an account deletion orphaned
// (orphaned_at: owed by the card it removed, even on a wallet a linked org
// keeps open) or on a wallet that is closed with no chargeable card. A
// failure that settles after the deletion committed leaves one, and so
// does a month close of a closed wallet that waits for a card. The hourly
// pass writes each off.
func (s *Store) CreditOrphanedCharges(ctx context.Context, limit int) ([]CreditCharge, error) {
	var out []CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+prefixCols("c.", creditChargeCols)+` FROM credit_charges c JOIN credit_wallets w ON w.wallet_id = c.wallet_id
			WHERE (c.status = 'failed' OR (c.status = 'pending' AND c.send_state = 'retry'))
			  AND (c.orphaned_at IS NOT NULL OR (w.closed_at IS NOT NULL
			   AND NOT EXISTS (SELECT 1 FROM credit_cards k WHERE k.wallet_id = c.wallet_id AND k.chargeable AND k.removed_at IS NULL)))
			ORDER BY c.created_at, c.charge_id LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCreditCharge(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditOrphanedCharges: %w", err)
	}
	return out, nil
}

// prefixCols qualifies every column of a comma-separated list.
func prefixCols(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = prefix + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// CreditChargeByProviderRef returns a charge by its provider's id: the
// transaction it was last sent as, or one it was sent as before it was
// reopened on a replaced card.
func (s *Store) CreditChargeByProviderRef(ctx context.Context, ref string) (CreditCharge, error) {
	var c CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE (provider_ref = $1 OR $1 = ANY(prior_provider_refs)) AND $1 <> '' ORDER BY provider_ref = $1 DESC LIMIT 1`, ref))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditChargeByProviderRef: %w", err)
	}
	return c, err
}

// CreditReopenFailedCharges moves a wallet's failed monthly charges back to
// pending (send state retry) when a new card replaces the one that
// declined them, so the retry pass sends them to the new card under the
// same charge ids; the transaction each was sent as is kept
// (prior_provider_refs) so a late payment of it is still recognized. The
// wallet's payment_failed is recomputed in the same transaction. Paid
// charges are never touched, and a declined auto top-up is final: it is
// never reopened (the node asks again if it still wants one). It returns
// how many moved. A charge an account deletion orphaned is never reopened:
// a card a linked org saves later does not pay the deleted account's bill.
func (s *Store) CreditReopenFailedCharges(ctx context.Context, walletID string, now time.Time) (int, error) {
	var n int
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE credit_charges SET status = 'pending', send_state = 'retry', send_error = '',
			prior_provider_refs = CASE WHEN provider_ref = '' OR provider_ref = ANY(prior_provider_refs) THEN prior_provider_refs
				ELSE (array_append(prior_provider_refs, provider_ref))[greatest(1, cardinality(prior_provider_refs) - 18):] END,
			provider_ref = '', updated_at = $2
			WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'failed' AND orphaned_at IS NULL`, walletID, now)
		if err != nil {
			return err
		}
		n = int(ct.RowsAffected())
		_, err = tx.Exec(ctx, `UPDATE credit_wallets SET updated_at = $2, payment_failed = EXISTS (
			SELECT 1 FROM credit_charges WHERE wallet_id = $1 AND kind = 'monthly' AND status = 'failed') WHERE wallet_id = $1`, walletID, now)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.CreditReopenFailedCharges: %w", err)
	}
	return n, nil
}

// CreditChargeOf returns a wallet's charge of a kind and ref.
func (s *Store) CreditChargeOf(ctx context.Context, walletID, kind, ref string) (CreditCharge, error) {
	var c CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE wallet_id = $1 AND kind = $2 AND ref = $3`, walletID, kind, ref))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditChargeOf: %w", err)
	}
	return c, err
}

// CreditAutoTopUpCents sums a wallet's auto top-up charges opened in
// [since, until) that are paid or pending (a failed or written-off one
// charged nothing), leaving out the charge except (a resend's own).
func (s *Store) CreditAutoTopUpCents(ctx context.Context, walletID string, since, until time.Time, except string) (int64, error) {
	var n int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(SUM(cents), 0) FROM credit_charges
			WHERE wallet_id = $1 AND kind = 'auto_topup' AND status IN ('paid', 'pending') AND created_at >= $2 AND created_at < $3
			  AND charge_id <> $4`, walletID, since, until, except).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.CreditAutoTopUpCents: %w", err)
	}
	return n, nil
}

// CreditChargeByID returns a charge.
func (s *Store) CreditChargeByID(ctx context.Context, id string) (CreditCharge, error) {
	var c CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges WHERE charge_id = $1`, id))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditChargeByID: %w", err)
	}
	return c, err
}

// CreditOwedChargeCents sums a wallet's monthly charges whose amount is
// still owed: pending in any send state (sending, sent, retry, unknown) and
// failed (declined, waiting for dunning or a new card), each once. A paid
// charge is in the ledger; a written-off one was forgiven.
func (s *Store) CreditOwedChargeCents(ctx context.Context, walletID string) (int64, error) {
	var n int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(SUM(cents), 0) FROM credit_charges
			WHERE wallet_id = $1 AND kind = 'monthly' AND status IN ('pending', 'failed')`, walletID).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.CreditOwedChargeCents: %w", err)
	}
	return n, nil
}

// CreditWalletsWithPeriod lists the open-or-closed wallets with a closed
// month (an invoice) in period: the month close's work list.
func (s *Store) CreditWalletsWithPeriod(ctx context.Context, period string) ([]string, error) {
	var out []string
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT wallet_id FROM credit_invoices WHERE period = $1 ORDER BY wallet_id`, period)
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
		return nil, fmt.Errorf("cloudserver/store.CreditWalletsWithPeriod: %w", err)
	}
	return out, nil
}

// CreditMailResult is the outbox's answer to a notice.
type CreditMailResult struct {
	Outbox     int64
	Already    bool
	Suppressed bool
}

// CreditQueueMail queues a notice once per (client, notice id). A notice
// to a suppressed address is recorded as suppressed with its address and
// text dropped.
func (s *Store) CreditQueueMail(ctx context.Context, client, noticeID, kind, org, to, subject, body, addressHash string, now time.Time) (CreditMailResult, error) {
	var r CreditMailResult
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT id, status FROM credit_mail_outbox WHERE client = $1 AND notice_id = $2`, client, noticeID).Scan(&r.Outbox, &status)
		if err == nil {
			r.Already, r.Suppressed = true, status == "suppressed"
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credit_mail_suppressions WHERE address_hash = $1)`, addressHash).Scan(&r.Suppressed); err != nil {
			return err
		}
		if r.Suppressed {
			return tx.QueryRow(ctx, `INSERT INTO credit_mail_outbox (client, notice_id, kind, org, status, created_at, done_at)
				VALUES ($1,$2,$3,$4,'suppressed',$5,$5) RETURNING id`, client, noticeID, kind, org, now).Scan(&r.Outbox)
		}
		return tx.QueryRow(ctx, `INSERT INTO credit_mail_outbox (client, notice_id, kind, org, to_address, subject, body, status, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'queued',$8) RETURNING id`, client, noticeID, kind, org, to, subject, body, now).Scan(&r.Outbox)
	})
	if err != nil {
		return r, fmt.Errorf("cloudserver/store.CreditQueueMail: %w", err)
	}
	return r, nil
}

// CreditSuppressAddress puts an address hash on the suppression list.
func (s *Store) CreditSuppressAddress(ctx context.Context, addressHash, reason string, now time.Time) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO credit_mail_suppressions (address_hash, reason, created_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, addressHash, reason, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditSuppressAddress: %w", err)
	}
	return nil
}

// CreditPaddleEventFirst records a Paddle event of the Usage account; first
// is false for one already handled (Paddle retries).
func (s *Store) CreditPaddleEventFirst(ctx context.Context, eventID, eventType, walletID string, now time.Time) (first bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `INSERT INTO credit_paddle_events (event_id, event_type, wallet_id, received_at, processed_at) VALUES ($1,$2,$3,$4,$4)
			ON CONFLICT (event_id) DO NOTHING`, eventID, eventType, nullIfEmpty(walletID), now)
		if err != nil {
			return err
		}
		first = ct.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditPaddleEventFirst: %w", err)
	}
	return first, nil
}

// CreditPaddleEventRefused records a Paddle event that moved no credit and
// why (a currency other than USD), for the operator. A redelivery keeps the
// first record.
func (s *Store) CreditPaddleEventRefused(ctx context.Context, eventID, eventType, walletID, reason string, now time.Time) error {
	if len(reason) > 200 {
		reason = reason[:200]
	}
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO credit_paddle_events (event_id, event_type, wallet_id, received_at, processed_at, refused)
			VALUES ($1,$2,$3,$4,NULL,$5) ON CONFLICT (event_id) DO NOTHING`, eventID, eventType, nullIfEmpty(walletID), now, reason)
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditPaddleEventRefused: %w", err)
	}
	return nil
}

// CreditRefusedPaddleEvent is a Paddle event that moved no credit.
type CreditRefusedPaddleEvent struct {
	EventID    string
	EventType  string
	WalletID   string
	Refused    string
	ReceivedAt time.Time
}

// CreditRefusedPaddleEvents lists the refused Paddle events, newest first.
func (s *Store) CreditRefusedPaddleEvents(ctx context.Context, limit int) ([]CreditRefusedPaddleEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var out []CreditRefusedPaddleEvent
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT event_id, event_type, COALESCE(wallet_id, ''), refused, received_at FROM credit_paddle_events
			WHERE refused <> '' ORDER BY received_at DESC, event_id LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e CreditRefusedPaddleEvent
			if err := rows.Scan(&e.EventID, &e.EventType, &e.WalletID, &e.Refused, &e.ReceivedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.CreditRefusedPaddleEvents: %w", err)
	}
	return out, nil
}

// CreditSweep deletes expired sign-up signals and clears the address and
// text of notices already sent or suppressed.
func (s *Store) CreditSweep(ctx context.Context, now time.Time) (signals, mails int64, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `DELETE FROM credit_signup_signals WHERE expires_at <= $1`, now)
		if err != nil {
			return err
		}
		signals = ct.RowsAffected()
		ct, err = tx.Exec(ctx, `UPDATE credit_mail_outbox SET to_address = NULL, subject = NULL, body = NULL
			WHERE status IN ('sent', 'suppressed') AND (to_address IS NOT NULL OR subject IS NOT NULL OR body IS NOT NULL)`)
		if err != nil {
			return err
		}
		mails = ct.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("cloudserver/store.CreditSweep: %w", err)
	}
	return signals, mails, nil
}

// CreditOldestPendingCharge returns a wallet's oldest pending charge of an
// amount (the catalog fallback's match of a charge transaction).
func (s *Store) CreditOldestPendingCharge(ctx context.Context, walletID string, cents int64) (CreditCharge, error) {
	var c CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE wallet_id = $1 AND cents = $2 AND status = 'pending' AND provider = 'paddle' ORDER BY created_at, charge_id LIMIT 1`, walletID, cents))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditOldestPendingCharge: %w", err)
	}
	return c, err
}

// CreditOldestPendingChargeOn returns the oldest pending charge of an
// amount last sent to a subscription (the catalog fallback's match when
// that subscription is no longer the card on file).
func (s *Store) CreditOldestPendingChargeOn(ctx context.Context, subscriptionID string, cents int64) (CreditCharge, error) {
	var c CreditCharge
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCreditCharge(tx.QueryRow(ctx, `SELECT `+creditChargeCols+` FROM credit_charges
			WHERE subscription_id = $1 AND subscription_id <> '' AND cents = $2 AND status = 'pending' AND provider = 'paddle'
			ORDER BY created_at, charge_id LIMIT 1`, subscriptionID, cents))
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("cloudserver/store.CreditOldestPendingChargeOn: %w", err)
	}
	return c, err
}

// CreditEmitRef appends an event to one ref's feed.
func (s *Store) CreditEmitRef(ctx context.Context, client, org, typ string, data map[string]any, now time.Time) error {
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return creditEmitTx(ctx, tx, "", CreditEventOut{Client: client, Org: org, Type: typ, Data: data}, now)
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.CreditEmitRef: %w", err)
	}
	return nil
}

// CreditRefundIn is one approved Paddle adjustment's ledger rows.
type CreditRefundIn struct {
	// Refund is the refund row (negative takes credit back, positive
	// restores it); its source_ref makes the whole adjustment idempotent.
	Refund CreditEntry
	// WriteOff, when set, lands beside it (a refunded month forgiven).
	WriteOff *CreditEntry
	// TransactionID and AdjustmentID name the shield rows.
	TransactionID, AdjustmentID string
}

// CreditApplyRefund lands an adjustment's rows in one transaction, with
// the wallet locked, and shields exactly the debt the refund itself left
// (credits.RefundShield): a write-off row, once, so that debt is never
// collected and no other debt is forgiven. A positive refund (a reversed
// chargeback) takes back what its transaction's shields still hold
// (credits.Unshield). added is false when the refund row was already in.
func (s *Store) CreditApplyRefund(ctx context.Context, walletID string, in CreditRefundIn) (added bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM credit_wallets WHERE wallet_id = $1 FOR UPDATE`, walletID); err != nil {
			return err
		}
		before, err := creditSumsTx(ctx, tx, walletID)
		if err != nil {
			return err
		}
		if added, err = creditAddTx(ctx, tx, walletID, in.Refund); err != nil || !added {
			return err
		}
		if in.WriteOff != nil {
			if _, err := creditAddTx(ctx, tx, walletID, *in.WriteOff); err != nil {
				return err
			}
		}
		after, err := creditSumsTx(ctx, tx, walletID)
		if err != nil {
			return err
		}
		shieldOf, unshieldOf := "writeoff:shield:"+in.TransactionID+":", "writeoff:unshield:"+in.TransactionID+":"
		var cents int64
		var ref, note string
		switch {
		case in.Refund.Cents < 0:
			cents = credits.RefundShield(before.BalanceCents, after.BalanceCents)
			ref, note = shieldOf+in.AdjustmentID, "debt left by the refund of "+in.TransactionID+": not billed"
		case in.Refund.Cents > 0:
			var held int64
			if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(cents), 0) FROM credit_ledger WHERE wallet_id = $1 AND kind = 'writeoff'
				AND (left(source_ref, length($2)) = $2 OR left(source_ref, length($3)) = $3)`, walletID, shieldOf, unshieldOf).Scan(&held); err != nil {
				return err
			}
			cents = -credits.Unshield(held, in.Refund.Cents)
			ref, note = unshieldOf+in.AdjustmentID, "the chargeback of "+in.TransactionID+" was reversed: its debt is owed again"
		}
		if cents == 0 {
			return nil
		}
		_, err = creditAddTx(ctx, tx, walletID, CreditEntry{Kind: credits.KindWriteOff, Cents: cents, SourceRef: ref, Note: note, CreatedAt: in.Refund.CreatedAt})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cloudserver/store.CreditApplyRefund: %w", err)
	}
	return added, nil
}
