package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// device_account_test.go covers the device twins of the console's account
// pages (device_account.go, T10 web/CLI parity): every twin needs the device
// PoP credential, answers with the console handler's own body, and keeps the
// console's checks: another account's org is invisible, a member is not an
// owner, a step-up the device cannot carry is refused.

// deviceJSON is one signed device request; it returns the status and the body.
func deviceJSON(t *testing.T, c *testClient, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	resp := c.do(c.signedReq(method, path, raw))
	out := map[string]any{}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestDeviceAccountTwinsRequireDevicePoP: no twin answers without the device
// credential (and a browser session cookie is not one).
func TestDeviceAccountTwinsRequireDevicePoP(t *testing.T) {
	h := newOrgsHarness(t)
	pc := h.portalLogin(t, "twin-cookie")
	for _, rt := range []struct{ method, path string }{
		{"POST", "/v1/orgs"},
		{"GET", "/v1/orgs/slug-availability?slug=x"},
		{"GET", "/v1/orgs/o"},
		{"PATCH", "/v1/orgs/o"},
		{"GET", "/v1/orgs/o/billing"},
		{"GET", "/v1/orgs/o/deletion"},
		{"POST", "/v1/orgs/o/deletion"},
		{"DELETE", "/v1/orgs/o/deletion"},
		{"GET", "/v1/orgs/o/signin-policy"},
		{"PUT", "/v1/orgs/o/signin-policy"},
		{"GET", "/v1/billing"},
		{"GET", "/v1/account/deletion-precheck"},
		{"GET", "/v1/exports"},
		{"GET", "/v1/connect/machines"},
	} {
		req, _ := http.NewRequest(rt.method, h.srv.URL+rt.path, nil)
		resp, err := pc.http.Do(req) // carries the console session cookie
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s with a session cookie and no device credential: %d, want 401", rt.method, rt.path, resp.StatusCode)
		}
	}
}

// TestDeviceAccountTwinsDoWhatTheConsoleDoes walks every twin as the owner's
// device and the console's refusals as another account's device and as a
// member's device.
func TestDeviceAccountTwinsDoWhatTheConsoleDoes(t *testing.T) {
	h := newOrgsHarness(t)
	ctx := context.Background()
	owner := h.login(t, "twin-owner")
	other := h.login(t, "twin-other")
	member := h.login(t, "twin-member")

	// Organizations page: slug check, create, show, rename, billing.
	if s, b := deviceJSON(t, owner, "GET", "/v1/orgs/slug-availability?slug=twin-team", nil); s != http.StatusOK || b["available"] != true {
		t.Fatalf("slug check: %d %v", s, b)
	}
	s, b := deviceJSON(t, owner, "POST", "/v1/orgs", map[string]string{"display_name": "Twin", "slug": "twin-team"})
	if s != http.StatusCreated {
		t.Fatalf("create: %d %v", s, b)
	}
	org, _ := b["org"].(map[string]any)
	id, _ := org["org_id"].(string)
	if id == "" || org["console_role"] != "owner" {
		t.Fatalf("create answer: %v", b)
	}
	if s, b := deviceJSON(t, owner, "GET", "/v1/orgs/"+id, nil); s != http.StatusOK || b["org"].(map[string]any)["slug"] != "twin-team" {
		t.Fatalf("show: %d %v", s, b)
	}
	// The console refuses a rename while the team is still being created, and
	// so does the twin.
	if s, b := deviceJSON(t, owner, "PATCH", "/v1/orgs/"+id, map[string]string{"display_name": "Early"}); s != http.StatusConflict || b["code"] != "org_provisioning" {
		t.Fatalf("rename while provisioning: %d %v, want 409 org_provisioning", s, b)
	}
	if _, err := h.pool.Exec(ctx, `UPDATE orgs SET status = 'active', host_id = 'h1', lifecycle_gen = 1 WHERE org_id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	if s, b := deviceJSON(t, owner, "PATCH", "/v1/orgs/"+id, map[string]string{"display_name": "Twin Two"}); s != http.StatusOK {
		t.Fatalf("rename: %d %v", s, b)
	}
	if s, b := deviceJSON(t, owner, "GET", "/v1/orgs/"+id+"/billing", nil); s != http.StatusOK {
		t.Fatalf("org billing: %d %v", s, b)
	}
	// Another account's device sees nothing of the org, as in the console.
	for _, rt := range []struct{ method, path string }{
		{"GET", "/v1/orgs/" + id},
		{"GET", "/v1/orgs/" + id + "/billing"},
		{"GET", "/v1/orgs/" + id + "/deletion"},
		{"GET", "/v1/orgs/" + id + "/signin-policy"},
	} {
		if s, b := deviceJSON(t, other, rt.method, rt.path, nil); s != http.StatusNotFound {
			t.Errorf("other account %s %s: %d %v, want 404", rt.method, rt.path, s, b)
		}
	}
	if s, _ := deviceJSON(t, other, "PATCH", "/v1/orgs/"+id, map[string]string{"display_name": "Hijack"}); s == http.StatusOK {
		t.Error("another account renamed the org")
	}

	// Sign-in policy: readable; a change needs a passkey sign-in in this
	// session, which a device never has, so the twin refuses as the console
	// refuses a session without one.
	if s, b := deviceJSON(t, owner, "GET", "/v1/orgs/"+id+"/signin-policy", nil); s != http.StatusOK {
		t.Fatalf("signin policy: %d %v", s, b)
	}
	if s, b := deviceJSON(t, owner, "PUT", "/v1/orgs/"+id+"/signin-policy", map[string]bool{"require_second_factor": true}); s != http.StatusForbidden || b["code"] != "passkey_signin_required" {
		t.Fatalf("signin policy set: %d %v, want 403 passkey_signin_required", s, b)
	}

	// Deletion: a member is not an owner; dev sign-in asks for the
	// re-presented credential; with it the owner's device schedules and cancels.
	if _, err := h.pool.Exec(ctx, `INSERT INTO org_members (org_id, account_id, console_role) VALUES ($1::uuid, $2::uuid, 'member')`, id, member.accountID); err != nil {
		t.Fatal(err)
	}
	if s, b := deviceJSON(t, owner, "GET", "/v1/orgs/"+id+"/deletion", nil); s != http.StatusOK || b["preview"] == nil {
		t.Fatalf("deletion view: %d %v", s, b)
	}
	if s, b := deviceJSON(t, member, "POST", "/v1/orgs/"+id+"/deletion", map[string]string{"confirm_slug": "twin-team", "broker_token": "dev:twin-member"}); s != http.StatusForbidden || b["code"] != "not_owner" {
		t.Fatalf("member deletion: %d %v, want 403 not_owner", s, b)
	}
	if s, b := deviceJSON(t, owner, "POST", "/v1/orgs/"+id+"/deletion", map[string]string{"confirm_slug": "twin-team"}); s != http.StatusUnauthorized || b["code"] != "reauth_required" {
		t.Fatalf("no credential: %d %v, want 401 reauth_required", s, b)
	}
	// A step-up authorization id is a browser-session proof: the twin never
	// presents one, so on dev sign-in it still asks for the credential.
	if s, b := deviceJSON(t, owner, "POST", "/v1/orgs/"+id+"/deletion", map[string]string{"confirm_slug": "twin-team", "step_up_authorization_id": "x"}); s != http.StatusUnauthorized || b["code"] != "reauth_required" {
		t.Fatalf("step-up id from a device: %d %v, want 401 reauth_required", s, b)
	}
	if s, b := deviceJSON(t, owner, "POST", "/v1/orgs/"+id+"/deletion", map[string]string{"confirm_slug": "twin-team", "broker_token": "dev:twin-owner"}); s != http.StatusAccepted {
		t.Fatalf("owner deletion: %d %v", s, b)
	}
	if s, b := deviceJSON(t, owner, "DELETE", "/v1/orgs/"+id+"/deletion", nil); s != http.StatusOK {
		t.Fatalf("cancel deletion: %d %v", s, b)
	}

	// Account pages: billing, the deletion precheck, exports, machines.
	for _, p := range []string{"/v1/billing", "/v1/account/deletion-precheck", "/v1/exports", "/v1/connect/machines"} {
		if s, b := deviceJSON(t, owner, "GET", p, nil); s != http.StatusOK {
			t.Errorf("GET %s: %d %v", p, s, b)
		}
	}
	s, b = deviceJSON(t, owner, "POST", "/v1/export", nil)
	if s != http.StatusCreated {
		t.Fatalf("export: %d %v", s, b)
	}
	if s, b := deviceJSON(t, owner, "GET", "/v1/exports", nil); s != http.StatusOK || len(b["exports"].([]any)) != 1 {
		t.Fatalf("exports list after one export: %d %v", s, b)
	}
	if s, b := deviceJSON(t, other, "GET", "/v1/exports", nil); s != http.StatusOK || len(b["exports"].([]any)) != 0 {
		t.Fatalf("another account's exports list: %d %v", s, b)
	}
}

// TestDeviceRevokeIsAudited: signing a machine out from a device writes the
// device_revoked audit row, as the console's revoke writes its own.
func TestDeviceRevokeIsAudited(t *testing.T) {
	h := newOrgsHarness(t)
	a := h.login(t, "rev-a")
	b := h.login(t, "rev-a")
	s, body := deviceJSON(t, a, "GET", "/v1/devices", nil)
	if s != http.StatusOK {
		t.Fatalf("devices: %d %v", s, body)
	}
	var target string
	for _, d := range body["devices"].([]any) {
		m := d.(map[string]any)
		if m["thumbprint"] == b.thumbprint {
			target, _ = m["id"].(string)
		}
	}
	if target == "" {
		t.Fatalf("second device not listed: %v", body)
	}
	if s, body := deviceJSON(t, a, "DELETE", "/v1/devices/"+target, nil); s != http.StatusOK {
		t.Fatalf("revoke: %d %v", s, body)
	}
	var n int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM security_audit_events WHERE event_type = 'device_revoked'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("device_revoked audit rows = %d, want 1", n)
	}
}
