package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// portal_logout_test.go: PORTAL-LOGOUT-1 (v1.49.0). Signing out of the
// console used to end only our session: AuthKit kept its own, so the next
// "Continue" signed the same person straight back in and nobody could switch
// account. The sign-out now hands the browser AuthKit's own sign-out for the
// session id the sign-in recorded (cloud 0166), returning to the console's
// signed-out page.

func TestPortalLogoutEndsTheAuthKitSession(t *testing.T) {
	h := newWorkOSHarness(t, true)
	hc, csrf, _ := h.signIn(t, "logout-lena")

	resp := mutate(t, hc, http.MethodPost, h.srv.URL+"/portal/auth/logout", csrf, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var body struct {
		Status    string `json:"status"`
		LogoutURL string `json:"logout_url"`
	}
	decode(t, resp, &body)
	if body.Status != "signed_out" {
		t.Fatalf("status = %q, want signed_out", body.Status)
	}
	u, err := url.Parse(body.LogoutURL)
	if err != nil || body.LogoutURL == "" {
		t.Fatalf("logout_url = %q (%v), want AuthKit's sign-out", body.LogoutURL, err)
	}
	// Beside the configured authorize endpoint (the fake AuthKit here).
	fake, _ := url.Parse(h.workos.srv.URL)
	if u.Scheme != fake.Scheme || u.Host != fake.Host || u.Path != "/user_management/sessions/logout" {
		t.Fatalf("logout_url = %s, want %s/user_management/sessions/logout", u, h.workos.srv.URL)
	}
	q := u.Query()
	if q.Get("session_id") != "session_logout-lena" {
		t.Errorf("session_id = %q, want the sign-in's AuthKit session", q.Get("session_id"))
	}
	if back := q.Get("return_to"); !strings.HasSuffix(back, "/portal/?signed_out=1") || !strings.HasPrefix(back, "http") {
		t.Errorf("return_to = %q, want the console's signed-out page", back)
	}
	// Our own session is over too.
	if r := mutate(t, hc, http.MethodGet, h.srv.URL+"/portal/api/overview", "", ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("overview after logout status=%d, want 401", r.StatusCode)
	}
}

// TestPortalLogoutWithoutAuthKitSession: a session with no recorded AuthKit
// session (signed in before cloud 0166, or dev auth) still signs out, with no
// logout_url (there is nothing at AuthKit to end).
func TestPortalLogoutWithoutAuthKitSession(t *testing.T) {
	h := newHarness(t)
	c := h.portalLogin(t, "logout-dev")
	resp := c.mutate("POST", "/portal/auth/logout", nil, c.csrf)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var body map[string]string
	decode(t, resp, &body)
	if body["status"] != "signed_out" || body["logout_url"] != "" {
		t.Fatalf("body = %v, want signed_out and no logout_url", body)
	}
}
