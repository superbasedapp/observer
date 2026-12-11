package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// exchangeWithAccept drives POST /v1/auth/exchange for subject carrying
// accept ("" for none).
func exchangeWithAccept(t *testing.T, h *harness, subject, accept string) *http.Response {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	resp, err := h.srv.Client().Get(h.srv.URL + "/v1/auth/nonce")
	if err != nil {
		t.Fatalf("nonce: %v", err)
	}
	var nb struct{ Nonce string }
	decode(t, resp, &nb)
	sig := ed25519.Sign(priv, exchangeSigningInput(nb.Nonce, pub))
	m := map[string]string{
		"workos_access_token": "dev:" + subject,
		"device_public_key":   base64.RawURLEncoding.EncodeToString(pub),
		"device_label":        "l2-terms",
		"nonce":               nb.Nonce,
		"signature":           base64.RawURLEncoding.EncodeToString(sig),
	}
	if accept != "" {
		m["accept"] = accept
	}
	b, _ := json.Marshal(m)
	return postJSON(t, h.srv.Client(), h.srv.URL+"/v1/auth/exchange", b)
}

// L2 (2026-12-06): a CLI sign-in that would create an account needs the
// sign-up acceptance like the browser's: without it nothing is created and
// the refusal names the documents and the list to send back; an old list is
// refused; with the current one the account records it; an existing account
// signs in from the CLI without one.
func TestExchangeNewAccountNeedsAcceptance(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	resp := exchangeWithAccept(t, h, "cli_new", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no acceptance: status %d", resp.StatusCode)
	}
	var body struct {
		Code            string                          `json:"code"`
		SignupAccept    string                          `json:"signup_accept"`
		SignupDocuments []struct{ Doc, Version string } `json:"signup_documents"`
	}
	decode(t, resp, &body)
	if body.Code != "acceptance_required" || body.SignupAccept != api.SignupAccept() || len(body.SignupDocuments) != 2 {
		t.Fatalf("refusal %+v", body)
	}
	if _, err := h.store.AccountForIdentity(ctx, "dev", "cli_new"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an account was left behind: %v", err)
	}

	if r := exchangeWithAccept(t, h, "cli_new", "terms:2000-01-01,privacy:1"); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("old list: status %d", r.StatusCode)
	}

	r := exchangeWithAccept(t, h, "cli_new", api.SignupAccept())
	if r.StatusCode != http.StatusOK {
		t.Fatalf("with acceptance: status %d", r.StatusCode)
	}
	var ok struct {
		AccountID string `json:"account_id"`
	}
	decode(t, r, &ok)
	rows, err := h.store.SignupAcceptances(ctx, ok.AccountID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("acceptances %+v %v", rows, err)
	}

	// The same person again (a new device): no acceptance needed, nothing
	// recorded twice.
	if r := exchangeWithAccept(t, h, "cli_new", ""); r.StatusCode != http.StatusOK {
		t.Fatalf("existing account: status %d", r.StatusCode)
	}
	if again, _ := h.store.SignupAcceptances(ctx, ok.AccountID); len(again) != len(rows) {
		t.Fatalf("recorded again: %d rows", len(again))
	}
}
