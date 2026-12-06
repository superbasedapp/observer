package api_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// signin_helpers_test.go holds the helpers the portal sign-in tests share.
// They live here, not in signintime_test.go, because the public tree drops
// signintime_test.go (it imports the private internal/orgserver/stepup)
// while oidc_reauth_test.go and providerclock_test.go, which call them too,
// stay public (the v1.49.0 preflight found the public tree's vet gate
// failing on the orphaned calls). Keep this file free of private imports.

// testSession is the browser session hc holds.
type testSession struct {
	AccountID, SessionID, raw string
}

// signInEpoch is where a sign-in test's stepClock starts: the real time,
// truncated to the second. It must not be a fixed date. The test browser's
// cookie jar judges cookie expiry on the real clock, and the session cookie
// expires at the server's (fake) clock plus the session lifetime, so a clock
// pinned to a date drops the cookie once that date is a lifetime in the past
// (the 2026-12-04 clocks failed every run after 2026-12-05 09:00 UTC).
func signInEpoch() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

// sessionOf introspects the session cookie hc holds.
func sessionOf(t *testing.T, h *workosHarness, hc *http.Client, now time.Time) testSession {
	t.Helper()
	u, _ := url.Parse(h.srv.URL)
	var raw string
	for _, c := range hc.Jar.Cookies(u) {
		if c.Name == devCookieName {
			raw = c.Value
		}
	}
	bp, err := h.store.IntrospectBrowserSession(context.Background(), raw, now)
	if err != nil || !bp.Valid {
		t.Fatalf("introspect: valid=%v err=%v", bp.Valid, err)
	}
	return testSession{AccountID: bp.AccountID, SessionID: bp.SessionID, raw: raw}
}

// securityAuditCount counts the audit events named event.
func securityAuditCount(t *testing.T, h *workosHarness, event string) int {
	t.Helper()
	var n int
	if err := h.store.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM security_audit_events WHERE event_type = $1`, event).Scan(&n); err != nil {
		t.Fatalf("count audits: %v", err)
	}
	return n
}

// countStepUpAuthorizations counts the account's step-up authorizations.
func countStepUpAuthorizations(t *testing.T, h *workosHarness, account string) int {
	t.Helper()
	var n int
	if err := h.store.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM step_up_authorizations WHERE account_id = $1::uuid`, account).Scan(&n); err != nil {
		t.Fatalf("count step-up authorizations: %v", err)
	}
	return n
}
