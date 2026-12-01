package cloudgateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
)

// relay_test.go pins the sealed relay family's gate (lane CCP-C): without a
// live relay consent record the gated calls refuse BEFORE the network; with
// one they reach only the relay routes, signed with the device credential;
// the opt-out is never gated.

type fakeRelayConsent struct{ c cloudrelay.Consent }

func (f fakeRelayConsent) CloudRelayConsent(context.Context) (cloudrelay.Consent, error) {
	return f.c, nil
}

func relayGateway(t *testing.T, consent RelayConsentSource, baseURL string) *Gateway {
	t.Helper()
	g, err := Open(Options{
		Relay:      consent,
		Cred:       &memCred{token: "api-token"},
		BaseURL:    baseURL,
		MaxRetries: 0,
		Backoff:    func(int) time.Duration { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestRelayGatedCallsMakeNoRequestWithoutConsent(t *testing.T) {
	srv := noRequestServer(t)
	k, _ := cloudrelay.GenerateKey(nil)
	now := time.Now()
	for name, src := range map[string]RelayConsentSource{
		"no source": nil,
		"never":     fakeRelayConsent{},
		"revoked":   fakeRelayConsent{cloudrelay.Consent{Version: cloudrelay.ConsentVersion, AcceptedAt: now, RevokedAt: now.Add(time.Second)}},
		"old text":  fakeRelayConsent{cloudrelay.Consent{Version: "ccp-relay-consent-v0", AcceptedAt: now}},
	} {
		g := relayGateway(t, src, srv.URL)
		if _, err := g.RelayRegister(context.Background(), k.PublicKey()); err == nil {
			t.Errorf("%s: register passed the gate", name)
		}
		if _, err := g.RelayPull(context.Background(), "0123456789abcdef", 5); err == nil {
			t.Errorf("%s: pull passed the gate", name)
		}
		if _, err := g.RelayAck(context.Background(), "0123456789abcdef", []string{"x"}); err == nil {
			t.Errorf("%s: ack passed the gate", name)
		}
	}
	g := relayGateway(t, fakeRelayConsent{}, srv.URL)
	if _, err := g.RelayPull(context.Background(), "0123456789abcdef", 5); !errors.Is(err, ErrRelayNotOptedIn) {
		t.Fatalf("err = %v", err)
	}
}

func TestRelayWithConsentReachesOnlyTheRelayRoutesSigned(t *testing.T) {
	k, _ := cloudrelay.GenerateKey(nil)
	tok, _ := cloudrelay.NewToken(nil)
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer api-token" || r.Header.Get("SBO-PoP") == "" {
			t.Errorf("%s %s not signed with the device credential", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/v1/relay/inbox":
			if r.Method == http.MethodPut {
				var body map[string]string
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["public_key"] != k.PublicKey() || body["consent_version"] != cloudrelay.ConsentVersion {
					t.Errorf("register body %v", body)
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"token":"` + tok + `","inbox":{"active":true,"key_id":"` + k.KeyID() + `"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"revoked":true,"deleted_frames":3}`))
		case "/v1/relay/pull":
			_, _ = w.Write([]byte(`{"frames":[]}`))
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	g := relayGateway(t, fakeRelayConsent{cloudrelay.Consent{Version: cloudrelay.ConsentVersion, AcceptedAt: time.Now()}}, srv.URL)
	reg, err := g.RelayRegister(context.Background(), k.PublicKey())
	if err != nil || reg.Token != tok {
		t.Fatalf("register: %+v %v", reg, err)
	}
	if frames, err := g.RelayPull(context.Background(), "0123456789abcdef", 5); err != nil || len(frames) != 0 {
		t.Fatalf("pull: %v %v", frames, err)
	}
	// The opt-out is ungated: it works with no consent source at all.
	off := relayGateway(t, nil, srv.URL)
	if res, err := off.BootstrapRelayRevoke(context.Background()); err != nil || !res.Revoked || res.DeletedFrames != 3 {
		t.Fatalf("revoke: %+v %v", res, err)
	}
	if got := strings.Join(paths, ","); got != "PUT /v1/relay/inbox,POST /v1/relay/pull,DELETE /v1/relay/inbox" {
		t.Fatalf("requests %s", got)
	}
}
