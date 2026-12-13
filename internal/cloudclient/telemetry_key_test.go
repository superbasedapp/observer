package cloudclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudpop"
)

// TestTelemetryKeyIsDerivedFromTheDeviceKey pins v1.49.2 TEL-S3: the
// telemetry lane signs with a key derived from the device key, never the
// device key itself, so the telemetry server and a SuperBased Cloud sign-in
// never see the same thumbprint. The derivation is stable for one device key
// and changes with it; only a LegacyDeviceKey client signs with the device
// key (to delete what v1.49.1 sent).
func TestTelemetryKeyIsDerivedFromTheDeviceKey(t *testing.T) {
	cred := testCred(t)
	mk := func(legacy bool) *TelemetryClient {
		t.Helper()
		c, err := NewTelemetry(TelemetryOptions{BaseURL: "https://example.invalid", Cred: cred, LegacyDeviceKey: legacy})
		if err != nil {
			t.Fatalf("NewTelemetry: %v", err)
		}
		return c
	}
	first := mk(false)
	priv, err := cred.LoadDeviceKey()
	if err != nil {
		t.Fatalf("LoadDeviceKey: %v", err)
	}
	deviceThumb := cloudpop.Thumbprint(priv.Public().(ed25519.PublicKey))
	if first.DeviceThumbprint() == deviceThumb {
		t.Fatal("telemetry signs with the device key itself; want a derived key")
	}
	if again := mk(false); again.DeviceThumbprint() != first.DeviceThumbprint() {
		t.Fatalf("derived key not stable: %s then %s", first.DeviceThumbprint(), again.DeviceThumbprint())
	}
	if legacy := mk(true); legacy.DeviceThumbprint() != deviceThumb {
		t.Fatalf("legacy client thumbprint = %s, want the device key's %s", legacy.DeviceThumbprint(), deviceThumb)
	}

	// A new device key (reset-id) gives a new telemetry key.
	if err := cred.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if fresh := mk(false); fresh.DeviceThumbprint() == first.DeviceThumbprint() {
		t.Fatal("a new device key kept the old telemetry key")
	}
}

// TestTelemetryExchangeNoCreateFlag pins v1.49.2 N1 on the wire: an exchange
// under WithoutTelemetryCreate carries no_create, a normal one does not, and
// both carry the derived public key with a signature that verifies under it.
func TestTelemetryExchangeNoCreateFlag(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n-1"})
		case "/v1/telemetry/exchange":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			bodies = append(bodies, b)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{
				"telemetry_token": "tok", "install_id": "inst-x", "tier": "baseline",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := NewTelemetry(TelemetryOptions{BaseURL: srv.URL, Cred: testCred(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewTelemetry: %v", err)
	}
	ctx := context.Background()
	if _, err := c.Exchange(WithoutTelemetryCreate(ctx)); err != nil {
		t.Fatalf("no-create exchange: %v", err)
	}
	if _, err := c.Exchange(ctx); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("server saw %d exchanges, want 2", len(bodies))
	}
	if v, _ := bodies[0]["no_create"].(bool); !v {
		t.Fatalf("no-create exchange body = %v, want no_create true", bodies[0])
	}
	if _, has := bodies[1]["no_create"]; has {
		t.Fatalf("plain exchange body carries no_create: %v", bodies[1])
	}
	for i, b := range bodies {
		pub, err := b64.DecodeString(b["device_public_key"].(string))
		if err != nil || cloudpop.Thumbprint(ed25519.PublicKey(pub)) != c.DeviceThumbprint() {
			t.Fatalf("exchange %d sent a key other than the derived telemetry key", i)
		}
		sig, _ := b64.DecodeString(b["signature"].(string))
		if !ed25519.Verify(ed25519.PublicKey(pub), TelemetrySigningInput(b["nonce"].(string), pub), sig) {
			t.Fatalf("exchange %d signature does not verify under the sent key", i)
		}
	}
}
