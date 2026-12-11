package orgclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSandboxGatewayClient walks the four agent routes against a scripted
// server: the bearer rides every call, a refusal comes back as its code and
// message, revoke tolerates an unknown key, an old server reads as not
// served, and a minted key never prints.
func TestSandboxGatewayClient(t *testing.T) {
	ctx := context.Background()
	const secret = "sbo-vk-0123456789abcdef0123456789abcdef"
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("%s %s: no bearer", r.Method, r.URL.Path)
		}
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/agent/ai-gateway/sandbox-route":
			writeTestJSON(w, http.StatusOK, map[string]any{
				"offered": true, "code": "ok",
				"gateway_url": "https://gw.example.test", "upstreams": map[string]string{"anthropic": "anthropic"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/agent/ai-gateway/sandbox-keys":
			var b SandboxGatewayMint
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.RunID != "run-1" {
				t.Errorf("mint body %+v %v", b, err)
			}
			writeTestJSON(w, http.StatusCreated, map[string]any{
				"key": secret, "key_id": "vk-sbx-1",
				"expires_at": "2026-12-07T14:00:00Z", "gateway_url": "https://gw.example.test", "upstream": "anthropic",
			})
		case r.URL.Path == "/api/agent/ai-gateway/sandbox-keys/vk-sbx-1/renew":
			writeTestJSON(w, http.StatusConflict, map[string]string{
				"error": "key_revoked", "code": "key_revoked",
				"message": "this run's gateway key was revoked (member_lost_access); start a new run",
			})
		case r.URL.Path == "/api/agent/ai-gateway/sandbox-keys/vk-sbx-1/revoke":
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/agent/ai-gateway/sandbox-keys/gone/revoke":
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "code": "not_found", "message": "no such sandbox gateway key of yours"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, _, _ := enrolledClient(t, srv.URL)

	route, err := c.SandboxGatewayRoute(ctx)
	if err != nil || !route.Offered || route.Upstreams["anthropic"] != "anthropic" {
		t.Fatalf("route %+v %v", route, err)
	}
	k, err := c.MintSandboxGatewayKey(ctx, SandboxGatewayMint{RunID: "run-1", Machine: "m", Tool: "claude-code", Provider: "anthropic", TTLSeconds: 3600})
	if err != nil || k.Key != secret || k.KeyID != "vk-sbx-1" {
		t.Fatalf("mint %v %v", k, err)
	}
	for _, f := range []string{"%v", "%+v", "%s", "%#v"} {
		if strings.Contains(fmt.Sprintf(f, k), secret) {
			t.Errorf("%s printed the key", f)
		}
	}
	_, err = c.RenewSandboxGatewayKey(ctx, "vk-sbx-1", 7200)
	var ref *SandboxGatewayRefusal
	if !errors.As(err, &ref) || ref.Code != "key_revoked" || !strings.Contains(err.Error(), "start a new run") {
		t.Fatalf("renew refusal %v", err)
	}
	if err := c.RevokeSandboxGatewayKey(ctx, "vk-sbx-1", "run_settled"); err != nil {
		t.Fatalf("revoke %v", err)
	}
	if err := c.RevokeSandboxGatewayKey(ctx, "gone", "run_settled"); err != nil {
		t.Fatalf("revoke of an unknown key %v", err)
	}

	old := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(old.Close)
	oc, _, _ := enrolledClient(t, old.URL)
	if _, err := oc.SandboxGatewayRoute(ctx); !errors.Is(err, ErrSandboxGatewayNotServed) {
		t.Fatalf("old server %v", err)
	}
	if len(seen) != 5 {
		t.Fatalf("calls %v", seen)
	}
}
