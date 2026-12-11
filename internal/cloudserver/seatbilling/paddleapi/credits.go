package paddleapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// credits.go holds the two calls usage credits makes (design
// docs/plans/credits-billing-design-2026-12-07.md section 4): a
// transaction the browser completes with Paddle.js (the $0 Usage account
// that puts a card on file, or a one-off credit top-up) and a one-time
// charge to that subscription (the month's pay-as-you-go, an auto top-up).
// The amounts are integer US cents; Paddle takes them as strings of the
// lowest denomination. Every custom price is tax_mode external: tax is
// added on top, whatever the account's own tax setting (decided 2026-09-13,
// docs/paddle-go-live-checklist.md), so a credit or a month is never netted
// down by a tax-inclusive country. A transaction is opened in USD.

// ErrNoClearAnswer wraps a charge whose request was made but whose answer
// is unknown (no response, an unreadable one): the charge may have been
// made, so it must not be sent again before someone checks Paddle. A Paddle
// refusal is an *APIError instead; an error with neither was refused here,
// before any request.
var ErrNoClearAnswer = errors.New("paddleapi: no clear answer to the charge")

// ErrTransactionID means the id is not a Paddle transaction id.
var ErrTransactionID = errors.New("paddleapi: not a Paddle transaction id")

// ValidTransactionID reports a Paddle transaction id (txn_...).
func ValidTransactionID(id string) bool { return paddleID(id, "txn_") }

// ValidPriceID reports a Paddle price id (pri_...).
func ValidPriceID(id string) bool { return paddleID(id, "pri_") }

// ValidProductID reports a Paddle product id (pro_...).
func ValidProductID(id string) bool { return paddleID(id, "pro_") }

// TaxModeExternal is the tax mode of every custom price: tax added on top.
const TaxModeExternal = "external"

// CurrencyUSD is the one currency usage credits bills in.
const CurrencyUSD = "USD"

// CentPriceMaxQuantity is the most units of a one-cent catalog price one
// charge carries (Paddle's default maximum quantity of a price).
const CentPriceMaxQuantity = 999_999

// CustomPrice is a non-catalog price of one item: what a top-up or a month
// costs is only known at the time.
type CustomPrice struct {
	// ProductID is the catalog product the price belongs to.
	ProductID string
	// Description is what the customer reads on the invoice.
	Description string
	// AmountCents is the price in US cents (more than zero).
	AmountCents int64
	// CustomData is carried on the price, read back from the webhook.
	CustomData map[string]string
}

// TransactionRequest opens a transaction the browser completes. Exactly
// one of PriceID (a catalog price: the Usage account) or Custom (a top-up)
// is set.
type TransactionRequest struct {
	PriceID string
	Custom  *CustomPrice
	// Quantity is the catalog price's quantity (1 when zero): the fallback
	// bills an amount as a one-cent catalog price times its cents.
	Quantity int
	// CustomerID binds the transaction to a known Paddle customer (empty
	// lets the checkout collect one).
	CustomerID string
	// CustomData is carried on the transaction (and on the subscription it
	// makes), read back from the webhooks.
	CustomData map[string]string
}

// Transaction is what usage credits reads of a transaction.
type Transaction struct {
	ID             string
	Status         string
	CustomerID     string
	SubscriptionID string
	CheckoutURL    string
}

type wirePrice struct {
	Description string            `json:"description"`
	ProductID   string            `json:"product_id"`
	UnitPrice   wireMoney         `json:"unit_price"`
	TaxMode     string            `json:"tax_mode"`
	CustomData  map[string]string `json:"custom_data,omitempty"`
}

type wireMoney struct {
	Amount       string `json:"amount"`
	CurrencyCode string `json:"currency_code"`
}

type wireItem struct {
	PriceID  string     `json:"price_id,omitempty"`
	Price    *wirePrice `json:"price,omitempty"`
	Quantity int        `json:"quantity"`
}

func (p *CustomPrice) wire() (*wirePrice, error) {
	if p == nil {
		return nil, nil
	}
	if !ValidProductID(p.ProductID) {
		return nil, errors.New("paddleapi: a custom price needs a Paddle product id (pro_...)")
	}
	if p.AmountCents <= 0 {
		return nil, errors.New("paddleapi: a custom price must be more than zero")
	}
	if strings.TrimSpace(p.Description) == "" {
		return nil, errors.New("paddleapi: a custom price needs a description")
	}
	return &wirePrice{
		Description: p.Description, ProductID: p.ProductID, TaxMode: TaxModeExternal, CustomData: p.CustomData,
		UnitPrice: wireMoney{Amount: fmt.Sprintf("%d", p.AmountCents), CurrencyCode: CurrencyUSD},
	}, nil
}

type wireTransaction struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	CustomerID     string `json:"customer_id"`
	SubscriptionID string `json:"subscription_id"`
	Checkout       struct {
		URL string `json:"url"`
	} `json:"checkout"`
}

// CreateTransaction opens a transaction (POST /transactions) that the
// browser completes with Paddle.js. It needs an API key with transaction
// write permission.
func (c *Client) CreateTransaction(ctx context.Context, req TransactionRequest) (Transaction, error) {
	if (req.PriceID == "") == (req.Custom == nil) {
		return Transaction{}, errors.New("paddleapi: a transaction is a catalog price or a custom price, exactly one")
	}
	if req.PriceID != "" && !ValidPriceID(req.PriceID) {
		return Transaction{}, errors.New("paddleapi: not a Paddle price id")
	}
	if req.CustomerID != "" && !ValidCustomerID(req.CustomerID) {
		return Transaction{}, fmt.Errorf("paddleapi: %w", ErrCustomerID)
	}
	price, err := req.Custom.wire()
	if err != nil {
		return Transaction{}, err
	}
	body := struct {
		Items          []wireItem        `json:"items"`
		CustomerID     string            `json:"customer_id,omitempty"`
		CurrencyCode   string            `json:"currency_code"`
		CollectionMode string            `json:"collection_mode"`
		CustomData     map[string]string `json:"custom_data,omitempty"`
	}{
		Items:      []wireItem{{PriceID: req.PriceID, Price: price, Quantity: max(req.Quantity, 1)}},
		CustomerID: req.CustomerID, CurrencyCode: CurrencyUSD, CollectionMode: "automatic", CustomData: req.CustomData,
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Transaction{}, fmt.Errorf("paddleapi: encode transaction: %w", err)
	}
	data, err := c.call(ctx, http.MethodPost, "/transactions", b)
	if err != nil {
		return Transaction{}, err
	}
	var w wireTransaction
	if err := json.Unmarshal(data, &w); err != nil {
		return Transaction{}, fmt.Errorf("paddleapi: decode transaction: %w", err)
	}
	if !ValidTransactionID(w.ID) {
		return Transaction{}, fmt.Errorf("paddleapi: %w in the answer", ErrTransactionID)
	}
	return Transaction{ID: w.ID, Status: w.Status, CustomerID: w.CustomerID, SubscriptionID: w.SubscriptionID, CheckoutURL: w.Checkout.URL}, nil
}

// ChargeRequest is a one-time charge to a subscription, billed at once:
// a non-catalog Price, or (the catalog fallback, design section 4) a
// catalog PriceID with no billing cycle times Quantity.
type ChargeRequest struct {
	Price    CustomPrice
	PriceID  string
	Quantity int
	// PreventOnFailure keeps nothing applied when the payment fails (Paddle
	// on_payment_failure prevent_change: an auto top-up); otherwise the
	// charge stays owed and Paddle's dunning runs (apply_change: the month's
	// pay-as-you-go).
	PreventOnFailure bool
}

// ChargeSubscription bills a one-time charge to a subscription
// (POST /subscriptions/{id}/charge, effective_from immediately). Paddle
// answers with the subscription; the transaction it makes arrives through
// the webhooks, carrying the price's custom data. It needs an API key with
// subscription write permission.
func (c *Client) ChargeSubscription(ctx context.Context, subscriptionID string, req ChargeRequest) error {
	if !ValidSubscriptionID(subscriptionID) {
		return fmt.Errorf("paddleapi: %w", ErrSubscriptionID)
	}
	item := wireItem{Quantity: 1}
	if req.PriceID != "" {
		if !ValidPriceID(req.PriceID) || req.Quantity < 1 || req.Quantity > CentPriceMaxQuantity {
			return fmt.Errorf("paddleapi: a catalog charge needs a Paddle price id and a quantity from 1 to %d", CentPriceMaxQuantity)
		}
		item.PriceID, item.Quantity = req.PriceID, req.Quantity
	} else {
		price, err := req.Price.wire()
		if err != nil {
			return err
		}
		item.Price = price
	}
	onFailure := "apply_change"
	if req.PreventOnFailure {
		onFailure = "prevent_change"
	}
	body := struct {
		EffectiveFrom    string     `json:"effective_from"`
		Items            []wireItem `json:"items"`
		OnPaymentFailure string     `json:"on_payment_failure"`
	}{EffectiveFrom: "immediately", Items: []wireItem{item}, OnPaymentFailure: onFailure}
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("paddleapi: encode charge: %w", err)
	}
	_, err = c.do(ctx, http.MethodPost, subscriptionID, "/charge", b)
	var ae *APIError
	if err != nil && !errors.As(err, &ae) {
		return fmt.Errorf("%w: %w", ErrNoClearAnswer, err)
	}
	return err
}

// SubscriptionTransaction is what usage credits reads of a subscription's
// transaction when it reconciles a charge sent without a clear answer.
type SubscriptionTransaction struct {
	ID           string
	Status       string
	Origin       string
	CurrencyCode string
	Items        []TransactionItem
}

// TransactionItem is one item of a listed transaction.
type TransactionItem struct {
	PriceID    string
	Quantity   int
	CustomData map[string]string
}

type wireListedTransaction struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	Origin       string `json:"origin"`
	CurrencyCode string `json:"currency_code"`
	Items        []struct {
		Quantity int `json:"quantity"`
		Price    struct {
			ID         string            `json:"id"`
			CustomData map[string]string `json:"custom_data"`
		} `json:"price"`
	} `json:"items"`
}

// ListSubscriptionTransactions lists a subscription's transactions created
// at or after since, oldest first, at most 200 (GET /transactions with
// subscription_id and created_at[GTE]). Usage credits uses it to tell
// whether a charge whose request had no clear answer was made. It needs an
// API key with transaction read permission.
func (c *Client) ListSubscriptionTransactions(ctx context.Context, subscriptionID string, since time.Time) ([]SubscriptionTransaction, error) {
	if !ValidSubscriptionID(subscriptionID) {
		return nil, fmt.Errorf("paddleapi: %w", ErrSubscriptionID)
	}
	q := url.Values{}
	q.Set("subscription_id", subscriptionID)
	q.Set("created_at[GTE]", since.UTC().Format(time.RFC3339))
	q.Set("order_by", "created_at[ASC]")
	q.Set("per_page", "200")
	data, err := c.call(ctx, http.MethodGet, "/transactions?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var w []wireListedTransaction
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("paddleapi: decode transactions: %w", err)
	}
	out := make([]SubscriptionTransaction, 0, len(w))
	for _, t := range w {
		st := SubscriptionTransaction{ID: t.ID, Status: t.Status, Origin: t.Origin, CurrencyCode: t.CurrencyCode}
		for _, it := range t.Items {
			st.Items = append(st.Items, TransactionItem{PriceID: it.Price.ID, Quantity: it.Quantity, CustomData: it.Price.CustomData})
		}
		out = append(out, st)
	}
	return out, nil
}
