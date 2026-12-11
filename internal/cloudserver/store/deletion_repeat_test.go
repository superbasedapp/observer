package store_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// deletion_repeat_test.go: an account deletion asked for twice at once
// commits once, and a deletion replayed from the journal after a restore
// closes the account's usage-credits wallet as the deletion did.

// TestConcurrentDeletionsCommitOnce: two deletions of one account with no
// step-up (the device route) both pass their billing steps before either
// commits. The second waits for the account billing lock, finds the
// account deleted and answers with the first one's request: one request
// row, one journal accepted record and one worker follow-up.
func TestConcurrentDeletionsCommitOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	// Both deletions meet in their billing steps, so neither has reached
	// its transaction when the other starts it.
	arrived := make(chan struct{}, 2)
	both := make(chan struct{})
	var once sync.Once
	f.s.SetDeletionCredits(func(context.Context, string) error {
		arrived <- struct{}{}
		if len(arrived) == 2 {
			once.Do(func() { close(both) })
		}
		select {
		case <-both:
		case <-time.After(10 * time.Second):
		}
		return nil
	})
	var (
		wg   sync.WaitGroup
		reqs [2]store.DeletionRequest
		errs [2]error
	)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reqs[i], errs[i] = f.s.CreateDeletionRequest(ctx, f.acct, f.now)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("deletion %d: %v", i, err)
		}
	}
	if reqs[0].ID == "" || reqs[0].ID != reqs[1].ID {
		t.Fatalf("requests %q and %q, want one request answered to both", reqs[0].ID, reqs[1].ID)
	}
	for _, q := range []struct{ what, sql string }{
		{"deletion requests", `SELECT count(*) FROM deletion_requests WHERE account_id = $1::uuid`},
		{"follow-ups", `SELECT count(*) FROM account_deletion_followups WHERE account_id = $1::uuid`},
	} {
		var n int
		if err := f.pool.QueryRow(ctx, q.sql, f.acct).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("%s = %d, want 1", q.what, n)
		}
	}
	body, err := os.ReadFile(f.journal)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(body), `"accepted"`); n != 1 {
		t.Fatalf("journal accepted records = %d, want 1:\n%s", n, body)
	}
}

// TestSuppressFromJournalClosesTheCreditsWallet: a restore that brings back
// a deleted account brings back its card and its open wallet too. The
// journal replay closes them as the deletion did: the card removed and not
// chargeable, the wallet closed.
func TestSuppressFromJournalClosesTheCreditsWallet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newDeletionBillingFixture(t)
	wallet := f.creditPortalCard(t, "paddle", "sub_usage")
	if _, err := f.s.CreateDeletionRequest(ctx, f.acct, f.now); err != nil {
		t.Fatalf("deletion: %v", err)
	}
	// The restore: the account, its card and its wallet as before the
	// deletion.
	for _, q := range []struct{ sql, arg string }{
		{`UPDATE accounts SET status = 'active', consent_generation = 0, deleted_at = NULL, purge_after = NULL WHERE account_id = $1::uuid`, f.acct},
		{`UPDATE credit_cards SET removed_at = NULL, chargeable = true WHERE wallet_id = $1`, wallet},
		{`UPDATE credit_wallets SET closed_at = NULL WHERE wallet_id = $1`, wallet},
		{`UPDATE credit_wallet_refs SET closed_at = NULL WHERE wallet_id = $1`, wallet},
	} {
		if _, err := f.pool.Exec(ctx, q.sql, q.arg); err != nil {
			t.Fatalf("restore %q: %v", q.sql, err)
		}
	}
	if n, err := f.s.SuppressFromJournal(ctx, f.now.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("SuppressFromJournal = %d %v, want 1", n, err)
	}
	card, err := f.s.CreditCardOf(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if !card.Removed || card.Chargeable {
		t.Fatalf("card after the replay: removed=%v chargeable=%v, want removed and not chargeable", card.Removed, card.Chargeable)
	}
	w, err := f.s.CreditWalletByID(ctx, wallet)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Closed {
		t.Fatal("the wallet is still open after the journal replay")
	}
}
