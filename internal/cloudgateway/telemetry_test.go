package cloudgateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestTelemetryLaneFailsClosedWithoutConsent proves the lane makes no network
// attempt at all while the live telemetry consent reads off, and that the
// user's own-data actions are not gated.
func TestTelemetryLaneFailsClosedWithoutConsent(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, `{"code":"unauthorized"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()

	gw, err := Open(Options{Cred: &memCred{}, BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	tier := "off"
	lane, err := gw.Telemetry(func() string { return tier })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := lane.Send(ctx, []byte("x")); !errors.Is(err, ErrTelemetryNotConsented) {
		t.Fatalf("Send err = %v; want ErrTelemetryNotConsented", err)
	}
	if _, err := lane.InstallID(ctx); !errors.Is(err, ErrTelemetryNotConsented) {
		t.Fatalf("InstallID err = %v", err)
	}
	if err := lane.SyncTier(ctx, "baseline", ""); !errors.Is(err, ErrTelemetryNotConsented) {
		t.Fatalf("SyncTier err = %v", err)
	}
	if _, err := lane.Config(ctx); !errors.Is(err, ErrTelemetryNotConsented) {
		t.Fatalf("Config err = %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server saw %d requests with consent off; want 0", n)
	}

	// Own-data actions still reach the server (the stub refuses them).
	if _, err := lane.OwnData(ctx, false); err == nil {
		t.Fatal("OwnData against a refusing stub returned nil error")
	}
	if hits.Load() == 0 {
		t.Fatal("OwnData made no request; own-data actions must not be gated")
	}

	// Consent on: the lane attempts the network.
	tier = "baseline"
	before := hits.Load()
	_, _ = lane.Send(ctx, []byte("x"))
	if hits.Load() == before {
		t.Fatal("Send with consent on made no request")
	}
}

func TestTelemetryLaneNeedsBaseURLAndConsent(t *testing.T) {
	gw, _ := Open(Options{Cred: &memCred{}})
	if _, err := gw.Telemetry(func() string { return "baseline" }); !errors.Is(err, ErrNoBaseURL) {
		t.Fatalf("no base URL err = %v; want ErrNoBaseURL", err)
	}
	gw, _ = Open(Options{Cred: &memCred{}, BaseURL: "https://example.invalid"})
	if _, err := gw.Telemetry(nil); err == nil {
		t.Fatal("nil consent source accepted")
	}
}

// notRegisteredServer answers every telemetry exchange the way a v1.49.2
// server answers a no_create exchange of a key it does not hold, and records
// the exchange bodies.
func notRegisteredServer(t *testing.T, bodies *[]map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n-1"})
		case "/v1/telemetry/exchange":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			*bodies = append(*bodies, b)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_registered","message":"no install"}`))
		default:
			t.Errorf("unexpected request %s %s: an own-data action got past a refused exchange", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestTelemetryOwnActionsNeverCreate pins v1.49.2 N1: every Own* action
// exchanges with no_create, and the server's not_registered answer comes back
// as ErrTelemetryNotRegistered.
func TestTelemetryOwnActionsNeverCreate(t *testing.T) {
	var bodies []map[string]any
	srv := notRegisteredServer(t, &bodies)
	gw, err := Open(Options{Cred: &memCred{}, BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	lane, err := gw.Telemetry(func() string { return "off" })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	actions := map[string]func() error{
		"OwnData":     func() error { _, err := lane.OwnData(ctx, false); return err },
		"OwnDelete":   func() error { _, err := lane.OwnDelete(ctx); return err },
		"OwnRevoke":   func() error { return lane.OwnRevoke(ctx) },
		"OwnWithdraw": func() error { return lane.OwnWithdraw(ctx) },
		"OwnLinkState": func() error {
			_, err := lane.OwnLinkState(ctx)
			return err
		},
		"OwnLinkLeave": func() error {
			_, err := lane.OwnLinkLeave(ctx)
			return err
		},
		"OwnLinkRemove": func() error {
			_, err := lane.OwnLinkRemove(ctx, "inst-other")
			return err
		},
		"OwnViewTokens": func() error {
			_, err := lane.OwnViewTokens(ctx)
			return err
		},
		"OwnViewTokenCreate": func() error {
			_, err := lane.OwnViewTokenCreate(ctx, "summary", time.Hour)
			return err
		},
		"OwnViewTokenRevoke": func() error {
			_, err := lane.OwnViewTokenRevoke(ctx, "")
			return err
		},
	}
	for name, act := range actions {
		before := len(bodies)
		if err := act(); !errors.Is(err, ErrTelemetryNotRegistered) {
			t.Errorf("%s err = %v; want ErrTelemetryNotRegistered", name, err)
		}
		if len(bodies) == before {
			t.Errorf("%s made no exchange", name)
			continue
		}
		if v, _ := bodies[len(bodies)-1]["no_create"].(bool); !v {
			t.Errorf("%s exchanged without no_create: %v", name, bodies[len(bodies)-1])
		}
	}
	if status, code, ok := TelemetryErrorCode(func() error { _, err := lane.OwnData(ctx, false); return err }()); !ok || status != http.StatusNotFound || code != "not_registered" {
		t.Fatalf("the server's error left the chain: status=%d code=%q ok=%v", status, code, ok)
	}
}

// TestLegacyTelemetryLane pins v1.49.2 TEL-S3's cleanup lane: with no device
// key it reaches nothing and creates no key; with one it deletes under the
// device key itself, with no_create.
func TestLegacyTelemetryLane(t *testing.T) {
	var bodies []map[string]any
	srv := notRegisteredServer(t, &bodies)
	cred := &memCred{}
	gw, err := Open(Options{Cred: cred, BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.LegacyTelemetry(); !errors.Is(err, ErrTelemetryNotRegistered) {
		t.Fatalf("LegacyTelemetry with no device key err = %v; want ErrTelemetryNotRegistered", err)
	}
	if cred.deviceOK {
		t.Fatal("LegacyTelemetry created a device key")
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	_ = cred.SaveDeviceKey(priv)
	legacy, err := gw.LegacyTelemetry()
	if err != nil {
		t.Fatalf("LegacyTelemetry: %v", err)
	}
	if _, err := legacy.OwnDelete(context.Background()); !errors.Is(err, ErrTelemetryNotRegistered) {
		t.Fatalf("legacy OwnDelete err = %v; want ErrTelemetryNotRegistered", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("server saw %d exchanges, want 1", len(bodies))
	}
	want := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	if bodies[0]["device_public_key"] != want {
		t.Fatal("legacy lane did not sign with the device key itself")
	}
	if v, _ := bodies[0]["no_create"].(bool); !v {
		t.Fatalf("legacy exchange without no_create: %v", bodies[0])
	}
}
