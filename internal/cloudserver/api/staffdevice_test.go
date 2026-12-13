package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth/passkey"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth/passkey/passkeytest"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffdevice_test.go proves the staff device login (L3; api/staffdevice.go,
// store/staffdevice.go, cloud fork step F003) against Postgres: a CLI starts
// a sign-in, a signed-in staff member approves it with a NEW passkey
// assertion bound to that grant, the CLI collects a staff session once, and
// that session writes with the cookie, the CSRF header and a reason, named
// in staff_actions, inside the browser's freshness window only. Needs
// Postgres (cloudtestpg; SKIPPED loudly without SBCI_TEST_PG_DSN).

// deviceStart is POST /staff/auth/device/code.
func (h *staffPGHarness) deviceStart(client string) (deviceCode, userCode string) {
	h.t.Helper()
	rec := h.do("POST", "/staff/auth/device/code", map[string]string{"client_id": client}, nil, nil)
	if rec.Code != http.StatusOK {
		h.t.Fatalf("device/code = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URI        string `json:"verification_uri"`
		Interval   int    `json:"interval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		h.t.Fatal(err)
	}
	if out.DeviceCode == "" || len(out.UserCode) != 9 || out.URI != staffPGOrigin+"/staff/device" || out.Interval < 1 {
		h.t.Fatalf("device/code answer = %s", rec.Body)
	}
	return out.DeviceCode, out.UserCode
}

// devicePoll is POST /staff/auth/device/token: the status, the RFC 8628 error
// code (empty on success) and the body.
func (h *staffPGHarness) devicePoll(deviceCode string) (int, string, map[string]string) {
	h.t.Helper()
	rec := h.do("POST", "/staff/auth/device/token", map[string]string{"device_code": deviceCode, "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}, nil, nil)
	out := map[string]string{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out["error"], out
}

// deviceApproveBegin is approve/begin as the browser session sess.
func (h *staffPGHarness) deviceApproveBegin(userCode string, sess *http.Cookie, csrf string) (*httptest.ResponseRecorder, string) {
	h.t.Helper()
	rec := h.do("POST", "/staff/api/device/approve/begin", map[string]string{"user_code": userCode}, []*http.Cookie{sess}, map[string]string{"X-SBCI-Staff-CSRF": csrf})
	var ro struct {
		PublicKey staffauth.RequestOptions `json:"publicKey"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ro)
	return rec, ro.PublicKey.Challenge
}

func staffActionsOf(t *testing.T, h *staffPGHarness) []store.StaffAction {
	t.Helper()
	a, err := h.app.ListStaffActions(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestStaffDeviceLoginWithPostgres(t *testing.T) {
	t.Parallel()
	h := newStaffPGHarness(t)
	ctx := context.Background()
	authA := api.NewStaffTestAuthenticator(51)
	authB := api.NewStaffTestAuthenticator(52)
	staffA, _, sessA, csrfA := h.staff(staffauth.RoleOps, authA)
	staffB, _, _, _ := h.staff(staffauth.RoleOps, authB)
	csrfH := map[string]string{"X-SBCI-Staff-CSRF": csrfA}

	device, code := h.deviceStart("observer-cloud staff login (test)")

	// Waiting: pending, then slow_down for a poll inside the interval.
	if st, e, _ := h.devicePoll(device); st != http.StatusBadRequest || e != "authorization_pending" {
		t.Fatalf("first poll = %d %s, want authorization_pending", st, e)
	}
	if st, e, _ := h.devicePoll(device); st != http.StatusBadRequest || e != "slow_down" {
		t.Fatalf("fast poll = %d %s, want slow_down", st, e)
	}

	// The staff member sees who asks before deciding, and who they approve as.
	pend := h.do("GET", "/staff/api/device/pending?user_code="+strings.ToLower(strings.ReplaceAll(code, "-", "")), nil, []*http.Cookie{sessA}, nil)
	if pend.Code != http.StatusOK || !strings.Contains(pend.Body.String(), `"requested_from":"192.0.2.1"`) ||
		!strings.Contains(pend.Body.String(), `"same_network":true`) || !strings.Contains(pend.Body.String(), staffA) ||
		!strings.Contains(pend.Body.String(), "observer-cloud staff login (test)") {
		t.Fatalf("pending = %d %s", pend.Code, pend.Body)
	}
	if rec := h.do("GET", "/staff/api/device/pending?user_code=BCDF-GHJK", nil, []*http.Cookie{sessA}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown code = %d, want 404", rec.Code)
	}

	// Approval without a fresh assertion: a finish with no ceremony of its
	// own is refused, and nothing is approved.
	noCeremony := h.do("POST", "/staff/api/device/approve/finish",
		map[string]any{"user_code": code, "credential": authA.Assert("AAAA", staffPGOrigin, staffPGRPID, store.StaffUserHandle(staffA))},
		[]*http.Cookie{sessA}, csrfH)
	if noCeremony.Code != http.StatusBadRequest || !strings.Contains(noCeremony.Body.String(), "ceremony_missing") {
		t.Fatalf("finish without a ceremony = %d %s", noCeremony.Code, noCeremony.Body)
	}
	// A sign-in ceremony (not bound to this grant) cannot approve it, even
	// with a valid assertion by the right staff member.
	signInBegin := h.do("POST", "/staff/auth/webauthn/assert/begin", nil, nil, nil)
	var sro struct {
		PublicKey staffauth.RequestOptions `json:"publicKey"`
	}
	_ = json.Unmarshal(signInBegin.Body.Bytes(), &sro)
	unbound := h.do("POST", "/staff/api/device/approve/finish",
		map[string]any{"user_code": code, "credential": authA.Assert(sro.PublicKey.Challenge, staffPGOrigin, staffPGRPID, store.StaffUserHandle(staffA))},
		[]*http.Cookie{sessA, recCookie(signInBegin, "__Host-sbci-staff-ceremony")}, csrfH)
	if unbound.Code != http.StatusNotFound {
		t.Fatalf("approval over a sign-in ceremony = %d %s, want 404", unbound.Code, unbound.Body)
	}
	// Another staff member's passkey answering A's approval ceremony.
	begin, challenge := h.deviceApproveBegin(code, sessA, csrfA)
	if begin.Code != http.StatusOK || challenge == "" || !strings.Contains(begin.Body.String(), `"grant"`) {
		t.Fatalf("approve/begin = %d %s", begin.Code, begin.Body)
	}
	wrong := h.do("POST", "/staff/api/device/approve/finish",
		map[string]any{"user_code": code, "credential": authB.Assert(challenge, staffPGOrigin, staffPGRPID, store.StaffUserHandle(staffB))},
		[]*http.Cookie{sessA, recCookie(begin, "__Host-sbci-staff-ceremony")}, csrfH)
	if wrong.Code != http.StatusForbidden || !strings.Contains(wrong.Body.String(), "wrong_staff_member") {
		t.Fatalf("another member's passkey = %d %s, want 403 wrong_staff_member", wrong.Code, wrong.Body)
	}
	if st, e, _ := h.devicePoll(device); e != "authorization_pending" && e != "slow_down" {
		t.Fatalf("after the refused approvals the poll = %d %s, want still pending", st, e)
	}

	// The approval: begin, A's own passkey over that challenge, finish.
	begin, challenge = h.deviceApproveBegin(code, sessA, csrfA)
	ok := h.do("POST", "/staff/api/device/approve/finish",
		map[string]any{"user_code": code, "credential": authA.Assert(challenge, staffPGOrigin, staffPGRPID, store.StaffUserHandle(staffA))},
		[]*http.Cookie{sessA, recCookie(begin, "__Host-sbci-staff-ceremony")}, csrfH)
	if ok.Code != http.StatusOK || !strings.Contains(ok.Body.String(), `"status":"approved"`) {
		t.Fatalf("approve/finish = %d %s", ok.Code, ok.Body)
	}

	// The CLI collects the session once.
	time.Sleep(10 * time.Millisecond)
	st, e, tok := h.devicePoll(device)
	if st != http.StatusOK || e != "" || tok["session"] == "" || tok["csrf_token"] == "" || tok["staff_id"] != staffA ||
		tok["cookie_name"] != "__Host-sbci-staff" || tok["csrf_header"] != "X-SBCI-Staff-CSRF" || tok["method"] != "device" || tok["role"] != "ops" {
		t.Fatalf("collect = %d %s %v", st, e, tok)
	}
	asserted, _ := time.Parse(time.RFC3339, tok["asserted_at"])
	expires, _ := time.Parse(time.RFC3339, tok["expires_at"])
	if time.Since(asserted) > time.Minute || expires.Sub(asserted) > store.DefaultStaffSessionTTL+time.Second {
		t.Errorf("asserted_at %s, expires_at %s: want the approval's time and at most a browser session's life", asserted, expires)
	}
	// Replay of the device code: nothing more.
	if st, e, again := h.devicePoll(device); st != http.StatusBadRequest || e != "invalid_grant" || again["session"] != "" {
		t.Fatalf("replayed device code = %d %s %v, want invalid_grant", st, e, again)
	}

	dev := &http.Cookie{Name: tok["cookie_name"], Value: tok["session"]}
	devH := map[string]string{"X-SBCI-Staff-CSRF": tok["csrf_token"]}
	me := h.do("GET", "/staff/api/me", nil, []*http.Cookie{dev}, nil)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), staffA) {
		t.Fatalf("device session /me = %d %s", me.Code, me.Body)
	}
	// A write: cookie + CSRF + reason; without the CSRF header it is refused.
	const org7 = "77777777-7777-4777-8777-777777777777"
	put := map[string]any{"value": map[string]any{"org": org7, "ingest": map[string]string{"mode": "pause"}}, "reason": "incident 7 (device login)"}
	if rec := h.do("PUT", "/staff/api/availability/org_controls/"+org7, put, []*http.Cookie{dev}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "csrf_failed") {
		t.Fatalf("device write without CSRF = %d %s", rec.Code, rec.Body)
	}
	if rec := h.do("PUT", "/staff/api/availability/org_controls/"+org7, map[string]any{"value": put["value"]}, []*http.Cookie{dev}, devH); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reason_required") {
		t.Fatalf("device write without a reason = %d %s", rec.Code, rec.Body)
	}
	if rec := h.do("PUT", "/staff/api/availability/org_controls/"+org7, put, []*http.Cookie{dev}, devH); rec.Code != http.StatusOK {
		t.Fatalf("device write = %d %s", rec.Code, rec.Body)
	}
	// staff_actions names the staff member on the approval, the session and
	// the write.
	seen := map[string]bool{}
	for _, a := range staffActionsOf(t, h) {
		if a.Actor != staffauth.Actor(staffA) {
			continue
		}
		switch {
		case a.Verb == string(staffauth.VerbDeviceApproved) && strings.Contains(a.Target, "observer-cloud staff login"):
			seen["approved"] = true
		case a.Verb == string(staffauth.VerbSessionStarted) && strings.HasPrefix(a.Target, "device:"):
			seen["session"] = true
		case a.Verb == string(staffauth.VerbAvailabilitySet) && a.Reason == "incident 7 (device login)":
			seen["write"] = true
		case a.Verb == string(staffauth.VerbActionRefused) && a.Reason == "wrong_staff_member":
			seen["wrong member"] = true
		}
	}
	for _, k := range []string{"approved", "session", "write", "wrong member"} {
		if !seen[k] {
			t.Errorf("staff_actions has no %s row naming the staff member", k)
		}
	}
	// A device session cannot approve another device login.
	device2, code2 := h.deviceStart("second")
	if rec := h.do("POST", "/staff/api/device/approve/begin", map[string]string{"user_code": code2}, []*http.Cookie{dev}, devH); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device_session") {
		t.Fatalf("a device session approving = %d %s", rec.Code, rec.Body)
	}
	// Fork review CLD-1: a device session reaches only what the CLI sends
	// with it. Support sign-in into a customer org, refusing a device login
	// and the console's reads need the browser.
	for _, tc := range []struct{ method, path string }{
		{"GET", oidcissuer.SupportAuthorizePath + "?client_id=x"},
		{"GET", "/staff/api/orgs"},
		{"GET", "/staff/api/log"},
	} {
		if rec := h.do(tc.method, tc.path, nil, []*http.Cookie{dev}, devH); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device_session") {
			t.Fatalf("device session %s %s = %d %s, want 403 device_session", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
	if rec := h.do("POST", "/staff/api/device/deny", map[string]string{"user_code": code2}, []*http.Cookie{dev}, devH); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device_session") {
		t.Fatalf("a device session refusing = %d %s", rec.Code, rec.Body)
	}
	// Refused in the console: access_denied.
	if rec := h.do("POST", "/staff/api/device/deny", map[string]string{"user_code": code2}, []*http.Cookie{sessA}, csrfH); rec.Code != http.StatusOK {
		t.Fatalf("deny = %d %s", rec.Code, rec.Body)
	}
	if _, e, _ := h.devicePoll(device2); e != "access_denied" {
		t.Fatalf("denied grant poll = %s, want access_denied", e)
	}
	// Expired: not approved in time.
	device3, _ := h.deviceStart("third")
	if _, err := h.pool.Exec(ctx, `UPDATE staff_device_grants SET created_at = created_at - interval '11 minutes', expires_at = expires_at - interval '11 minutes' WHERE device_hash <> ''
	   AND approved_at IS NULL AND denied_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	if _, e, _ := h.devicePoll(device3); e != "expired_token" {
		t.Fatalf("expired grant poll = %s, want expired_token", e)
	}
	// The write window is the browser's: 16 minutes after the approving
	// assertion the device session's write is refused (reauth_required).
	if _, err := h.pool.Exec(ctx, `UPDATE staff_sessions SET webauthn_at = webauthn_at - interval '16 minutes' WHERE method = 'device'`); err != nil {
		t.Fatal(err)
	}
	if rec := h.do("PUT", "/staff/api/availability/org_controls/"+org7, put, []*http.Cookie{dev}, devH); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("stale device write = %d %s, want 403 reauth_required", rec.Code, rec.Body)
	}
	// Sign-out (`observer-cloud staff logout`) revokes the row.
	if rec := h.do("POST", "/staff/auth/logout", nil, []*http.Cookie{dev}, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("device logout = %d %s", rec.Code, rec.Body)
	}
	if rec := h.do("GET", "/staff/api/me", nil, []*http.Cookie{dev}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after logout /me = %d, want 401", rec.Code)
	}
	if rec := h.do("GET", "/staff/api/me", nil, []*http.Cookie{sessA}, nil); rec.Code != http.StatusOK {
		t.Fatalf("the browser session after the device logout = %d", rec.Code)
	}
}

// TestStaffDeviceLoginBounds: the code route's live bound per network.
func TestStaffDeviceLoginBounds(t *testing.T) {
	t.Parallel()
	h := newStaffPGHarness(t)
	for i := range store.StaffDeviceMaxLivePerNetwork {
		if _, err := h.pool.Exec(context.Background(),
			`INSERT INTO staff_device_grants (device_hash, user_code, client, remote, network, created_at, expires_at)
			 VALUES (repeat($1, 64), $2, 'x', '198.51.100.9', '198.51.100.9', now(), now() + interval '10 minutes')`,
			string("abcdef0123"[i]), []string{"BCDF-GHJK", "BCDF-GHJL", "BCDF-GHJM", "BCDF-GHJN", "BCDF-GHJP"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("POST", staffPGOrigin+"/staff/auth/device/code", strings.NewReader(`{}`))
	req.RemoteAddr = "198.51.100.9:4000"
	rec := httptest.NewRecorder()
	h.staffH.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "slow_down") {
		t.Fatalf("a sixth waiting sign-in from one network = %d %s, want 429 slow_down", rec.Code, rec.Body)
	}
	// Another network still starts one.
	h.deviceStart("other network")
}

// TestStaffDeviceLoginOtherNetworkNeedsTypedCode (fork review CLD-1): a
// sign-in asked from another network than the approver's is approved only
// with the code typed again, so a link someone sent (which carries the code)
// cannot be approved from the page alone. The approver's own network needs
// no typed code (TestStaffDeviceLoginWithPostgres).
func TestStaffDeviceLoginOtherNetworkNeedsTypedCode(t *testing.T) {
	t.Parallel()
	h := newStaffPGHarness(t)
	_, _, sess, csrf := h.staff(staffauth.RoleOps, api.NewStaffTestAuthenticator(61))
	const code = "BCDF-GHJQ"
	if _, err := h.pool.Exec(context.Background(),
		`INSERT INTO staff_device_grants (device_hash, user_code, client, remote, network, created_at, expires_at)
		 VALUES (repeat('e', 64), $1, 'x', '198.51.100.9', '198.51.100.9', now(), now() + interval '10 minutes')`, code); err != nil {
		t.Fatal(err)
	}
	pend := h.do("GET", "/staff/api/device/pending?user_code="+code, nil, []*http.Cookie{sess}, nil)
	if pend.Code != http.StatusOK || !strings.Contains(pend.Body.String(), `"same_network":false`) {
		t.Fatalf("pending = %d %s, want same_network false", pend.Code, pend.Body)
	}
	csrfH := map[string]string{"X-SBCI-Staff-CSRF": csrf}
	for _, tc := range []struct {
		name    string
		confirm string
		want    int
	}{
		{"no typed code", "", http.StatusBadRequest},
		{"another code", "BCDF-GHJK", http.StatusBadRequest},
		{"the code, typed loosely", "bcdfghjq", http.StatusOK},
	} {
		body := map[string]string{"user_code": code}
		if tc.confirm != "" {
			body["confirm_code"] = tc.confirm
		}
		rec := h.do("POST", "/staff/api/device/approve/begin", body, []*http.Cookie{sess}, csrfH)
		if rec.Code != tc.want {
			t.Fatalf("%s: approve/begin = %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
		if tc.want == http.StatusBadRequest && !strings.Contains(rec.Body.String(), "confirm_code") {
			t.Errorf("%s: refusal = %s, want confirm_code", tc.name, rec.Body)
		}
	}
	// A code that is not waiting is not_found before any typed-code check.
	if rec := h.do("POST", "/staff/api/device/approve/begin", map[string]string{"user_code": "BCDF-GHJR"}, []*http.Cookie{sess}, csrfH); rec.Code != http.StatusNotFound {
		t.Errorf("unknown code = %d %s, want 404", rec.Code, rec.Body)
	}
}

// TestStaffDeviceLoginRealPasskey runs the approval with the production
// go-webauthn verifier and a software authenticator (passkeytest): the human
// step in production is the same ceremony in a browser.
func TestStaffDeviceLoginRealPasskey(t *testing.T) {
	t.Parallel()
	h := newStaffPGHarnessWith(t, passkey.New())
	ctx := context.Background()
	e, err := h.app.EnrolStaff(ctx, store.EnrolStaffInput{DisplayName: "Ops Real", Role: staffauth.RoleAdmin, Reason: "bootstrap", Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	a, err := passkeytest.New(61, passkeytest.ES256)
	if err != nil {
		t.Fatal(err)
	}
	if rec := h.passkeyRegister(e.RawCode, a); rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body)
	}
	signIn := h.passkeySignIn(a)
	if signIn.Code != http.StatusOK {
		t.Fatalf("sign-in = %d %s", signIn.Code, signIn.Body)
	}
	var si struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(signIn.Body.Bytes(), &si)
	sess := recCookie(signIn, "__Host-sbci-staff")

	device, code := h.deviceStart("real passkey")
	begin, challenge := h.deviceApproveBegin(code, sess, si.CSRF)
	if begin.Code != http.StatusOK {
		t.Fatalf("approve/begin = %d %s", begin.Code, begin.Body)
	}
	var ro struct {
		PublicKey staffauth.RequestOptions `json:"publicKey"`
	}
	_ = json.Unmarshal(begin.Body.Bytes(), &ro)
	if ro.PublicKey.UserVerification != "required" {
		t.Errorf("userVerification = %q, want required", ro.PublicKey.UserVerification)
	}
	cred, err := a.Assert(passkeytest.Ceremony{Challenge: challenge, Origin: staffPGOrigin, RPID: ro.PublicKey.RPID})
	if err != nil {
		t.Fatal(err)
	}
	fin := h.do("POST", "/staff/api/device/approve/finish", map[string]any{"user_code": code, "credential": json.RawMessage(cred)},
		[]*http.Cookie{sess, recCookie(begin, "__Host-sbci-staff-ceremony")}, map[string]string{"X-SBCI-Staff-CSRF": si.CSRF})
	if fin.Code != http.StatusOK {
		t.Fatalf("approve/finish = %d %s", fin.Code, fin.Body)
	}
	// The same assertion replayed against a new approval ceremony fails (the
	// challenge and the counter).
	_, code2 := h.deviceStart("replay")
	begin2, _ := h.deviceApproveBegin(code2, sess, si.CSRF)
	replay := h.do("POST", "/staff/api/device/approve/finish", map[string]any{"user_code": code2, "credential": json.RawMessage(cred)},
		[]*http.Cookie{sess, recCookie(begin2, "__Host-sbci-staff-ceremony")}, map[string]string{"X-SBCI-Staff-CSRF": si.CSRF})
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed assertion = %d %s, want 401", replay.Code, replay.Body)
	}
	time.Sleep(10 * time.Millisecond)
	if st, ec, tok := h.devicePoll(device); st != http.StatusOK || tok["staff_id"] != e.Staff.StaffID {
		t.Fatalf("collect = %d %s %v", st, ec, tok)
	}
}
