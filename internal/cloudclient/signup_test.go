package cloudclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

// L2 (2026-12-06): a first sign-in the cloud refuses for want of the
// sign-up acceptance comes back as a SignupRequiredError with the documents
// and the list; ExchangeAccepting sends the list and stores the token.
func TestExchangeSignupRequired(t *testing.T) {
	var accepts []string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/nonce", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n-1", "expires_at": "2099-01-01T00:00:00Z"})
	})
	mux.HandleFunc("/v1/auth/exchange", func(w http.ResponseWriter, r *http.Request) {
		var req exchangeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		accepts = append(accepts, req.Accept)
		if req.Accept == "" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "no Observer Cloud account yet", "code": "acceptance_required",
				"signup_accept": "terms:2026-12-03,privacy:4",
				"signup_documents": []map[string]string{
					{"doc": "terms", "version": "2026-12-03", "title": "Terms of Service", "url": "https://superbased.app/terms"},
					{"doc": "privacy", "version": "4", "title": "Privacy Policy", "url": "https://superbased.app/privacy"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"api_token": "tok-new", "expires_at": "2099-01-01T00:00:00Z", "device_id": "d"})
	})
	srv := startServer(t, mux)
	c, cred := newTestClient(t, srv.URL, "workos-access-tok")
	err := c.Exchange(context.Background())
	var sr *SignupRequiredError
	if !errors.As(err, &sr) || sr.Accept != "terms:2026-12-03,privacy:4" || len(sr.Documents) != 2 || sr.Documents[0].Title != "Terms of Service" {
		t.Fatalf("Exchange: %v (%+v)", err, sr)
	}
	if got, _ := cred.LoadAPIToken(); got != "" {
		t.Fatalf("a token was stored before the acceptance: %q", got)
	}
	if err := c.ExchangeAccepting(context.Background(), sr.Accept); err != nil {
		t.Fatalf("ExchangeAccepting: %v", err)
	}
	if got, _ := cred.LoadAPIToken(); got != "tok-new" {
		t.Fatalf("token %q", got)
	}
	if len(accepts) != 2 || accepts[0] != "" || accepts[1] != sr.Accept {
		t.Fatalf("accepts sent %q", accepts)
	}
}
