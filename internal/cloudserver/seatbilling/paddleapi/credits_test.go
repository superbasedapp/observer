package paddleapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serveOnce answers one expected request with a fixture and checks its
// method, path and body.
func serveOnce(t *testing.T, method, path, body, answer string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.Method != method || r.URL.Path != path {
			t.Errorf("request %s %s, want %s %s", r.Method, r.URL.Path, method, path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testKey || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers = %v", r.Header)
		}
		if strings.TrimSpace(string(got)) != strings.TrimSpace(body) {
			t.Errorf("body = %s\nwant   %s", got, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture(t, answer))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, testKey, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCreateTransactionForTheUsageAccount: the $0 Usage account price, one
// item, automatic collection, the session id as custom data.
func TestCreateTransactionForTheUsageAccount(t *testing.T) {
	t.Parallel()
	c := serveOnce(t, http.MethodPost, "/transactions", string(fixture(t, "create_transaction_card_request.json")), "create_transaction_card.json")
	txn, err := c.CreateTransaction(context.Background(), TransactionRequest{
		PriceID:    "pri_01jcusage00000000000000000",
		CustomData: map[string]string{"credits_session": "ses_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if txn.ID != "txn_01jcusage00000000000000000" || txn.Status != "ready" || !strings.HasPrefix(txn.CheckoutURL, "https://") {
		t.Fatalf("CreateTransaction = %+v", txn)
	}
}

// TestChargeSubscriptionSendsACustomPrice: a one-time charge billed at
// once, the amount as a string of cents, the charge id on the price.
func TestChargeSubscriptionSendsACustomPrice(t *testing.T) {
	t.Parallel()
	c := serveOnce(t, http.MethodPost, "/subscriptions/"+subID+"/charge", string(fixture(t, "charge_request.json")), "charge_subscription.json")
	err := c.ChargeSubscription(context.Background(), subID, ChargeRequest{Price: CustomPrice{
		ProductID:   "pro_01jcusage00000000000000000",
		Description: "superbased usage, 2026-11: pay-as-you-go past the credit", AmountCents: 2500,
		CustomData: map[string]string{"credits_charge": "chg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}})
	if err != nil {
		t.Fatal(err)
	}
}

// TestCreditCallsRefuseBadInput: nothing is sent for a malformed request.
func TestCreditCallsRefuseBadInput(t *testing.T) {
	t.Parallel()
	c, err := New("http://127.0.0.1:1", testKey, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, req := range map[string]TransactionRequest{
		"neither":    {},
		"both":       {PriceID: "pri_01jcusage00000000000000000", Custom: &CustomPrice{ProductID: "pro_01jcusage00000000000000000", Description: "x", AmountCents: 1}},
		"bad price":  {PriceID: "price_1"},
		"zero":       {Custom: &CustomPrice{ProductID: "pro_01jcusage00000000000000000", Description: "x"}},
		"no product": {Custom: &CustomPrice{Description: "x", AmountCents: 100}},
	} {
		if _, err := c.CreateTransaction(ctx, req); err == nil {
			t.Errorf("%s: CreateTransaction accepted it", name)
		}
	}
	if err := c.ChargeSubscription(ctx, subID, ChargeRequest{PriceID: "pri_01jccent000000000000000000", Quantity: CentPriceMaxQuantity + 1}); err == nil {
		t.Error("ChargeSubscription accepted a one-cent quantity past the price's maximum")
	}
	if err := c.ChargeSubscription(ctx, "nope", ChargeRequest{Price: CustomPrice{ProductID: "pro_01jcusage00000000000000000", Description: "x", AmountCents: 1}}); err == nil {
		t.Error("ChargeSubscription accepted a bad subscription id")
	}
}

// TestChargeSubscriptionCatalogFallback: a one-cent catalog price times
// the cents, when the deployment uses the fallback.
func TestChargeSubscriptionCatalogFallback(t *testing.T) {
	t.Parallel()
	want := `{"effective_from":"immediately","items":[{"price_id":"pri_01jccent000000000000000000","quantity":2500}],"on_payment_failure":"prevent_change"}`
	c := serveOnce(t, http.MethodPost, "/subscriptions/"+subID+"/charge", want, "charge_subscription.json")
	if err := c.ChargeSubscription(context.Background(), subID, ChargeRequest{PriceID: "pri_01jccent000000000000000000", Quantity: 2500, PreventOnFailure: true}); err != nil {
		t.Fatal(err)
	}
}

// TestCreateTransactionTopUpTaxOnTop: a top-up's custom price adds tax on
// top (tax_mode external) and the transaction is opened in USD.
func TestCreateTransactionTopUpTaxOnTop(t *testing.T) {
	t.Parallel()
	want := `{"items":[{"price":{"description":"superbased usage credit, top-up of $25.00","product_id":"pro_01jctopup00000000000000000","unit_price":{"amount":"2500","currency_code":"USD"},"tax_mode":"external"},"quantity":1}],"customer_id":"ctm_01jccustomer00000000000000","currency_code":"USD","collection_mode":"automatic","custom_data":{"credits_session":"ses_bbbbbbbbbbbbbbbbbbbbbbbbbb"}}`
	c := serveOnce(t, http.MethodPost, "/transactions", want, "create_transaction_card.json")
	if _, err := c.CreateTransaction(context.Background(), TransactionRequest{
		Custom:     &CustomPrice{ProductID: "pro_01jctopup00000000000000000", Description: "superbased usage credit, top-up of $25.00", AmountCents: 2500},
		CustomerID: "ctm_01jccustomer00000000000000",
		CustomData: map[string]string{"credits_session": "ses_bbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}); err != nil {
		t.Fatal(err)
	}
}

// TestChargeSubscriptionErrors: a Paddle refusal is an *APIError (nothing
// charged); a request that reached Paddle without a readable answer is
// ErrNoClearAnswer (the charge may have been made).
func TestChargeSubscriptionErrors(t *testing.T) {
	t.Parallel()
	req := ChargeRequest{Price: CustomPrice{ProductID: "pro_01jcusage00000000000000000", Description: "x", AmountCents: 100}}
	for name, tc := range map[string]struct {
		serve   http.HandlerFunc
		refused bool
	}{
		"refused": {serve: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"type":"request_error","code":"bad_request","detail":"not allowed"},"meta":{"request_id":"r1"}}`))
		}, refused: true},
		"unreadable answer": {serve: func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":`))
		}},
		"connection dropped": {serve: func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("no hijacker")
				return
			}
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		}},
	} {
		srv := httptest.NewServer(tc.serve)
		c, err := New(srv.URL, testKey, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		err = c.ChargeSubscription(context.Background(), subID, req)
		srv.Close()
		var ae *APIError
		switch {
		case err == nil:
			t.Errorf("%s: no error", name)
		case tc.refused && (!errors.As(err, &ae) || errors.Is(err, ErrNoClearAnswer)):
			t.Errorf("%s: %v, want an APIError", name, err)
		case !tc.refused && !errors.Is(err, ErrNoClearAnswer):
			t.Errorf("%s: %v, want ErrNoClearAnswer", name, err)
		}
	}
}

// TestListSubscriptionTransactions reads a subscription's transactions by
// subscription and creation time, with the items' custom data.
func TestListSubscriptionTransactions(t *testing.T) {
	t.Parallel()
	since := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/transactions" || q.Get("subscription_id") != subID ||
			q.Get("created_at[GTE]") != "2026-12-04T10:00:00Z" || q.Get("order_by") != "created_at[ASC]" {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		_, _ = w.Write(fixture(t, "list_transactions.json"))
	}))
	defer srv.Close()
	c, err := New(srv.URL, testKey, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ListSubscriptionTransactions(context.Background(), subID, since)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "txn_01jcchargelisted0000000000" || got[0].Items[0].CustomData["credits_charge"] != "chg_aaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		got[1].Origin != "subscription_recurring" || got[0].CurrencyCode != "USD" {
		t.Fatalf("transactions = %+v", got)
	}
	if _, err := c.ListSubscriptionTransactions(context.Background(), "nope", since); err == nil {
		t.Fatal("a bad subscription id was listed")
	}
}
