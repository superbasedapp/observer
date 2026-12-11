package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// signup_test.go: the sign-up acceptance (signup.go, fork F002). The
// sign-up record sent to central billing is signup_centralbilling_test.go.

// newSignupHarness is newWorkOSHarness with extra options.
func newSignupHarness(t *testing.T, extra func(*api.Options)) *workosHarness {
	t.Helper()
	fake := newFakeWorkOS(t, testWorkOSSecret)
	h := newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.Verifier = fakeWorkOSVerifier{}
		o.PortalWorkOSEnabled = true
		o.WorkOSClientID = "client_test"
		o.WorkOSAPIKey = testWorkOSSecret
		o.WorkOSAuthorizeURL = fake.srv.URL + "/authorize"
		o.WorkOSTokenURL = fake.srv.URL + "/token"
		if extra != nil {
			extra(o)
		}
	}})
	return &workosHarness{harness: h, workos: fake}
}

// A new account records the documents the sign-up page showed and when;
// with central billing off nothing is queued (no network prefix kept).
func TestSignupNewAccountRecordsAcceptance(t *testing.T) {
	h := newSignupHarness(t, nil)
	before := time.Now().Add(-time.Minute)
	_, _, account := h.signIn(t, "user_signup_new")
	rows, err := h.store.SignupAcceptances(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Doc] = r.Version
		if r.AcceptedAt.Before(before) || r.AcceptedAt.After(time.Now().Add(time.Minute)) {
			t.Errorf("%s accepted at %s", r.Doc, r.AcceptedAt)
		}
	}
	want := map[string]string{}
	for _, p := range strings.Split(api.SignupAccept(), ",") {
		d, v, _ := strings.Cut(p, ":")
		want[d] = v
	}
	if len(got) != len(want) || got["terms"] != want["terms"] || got["privacy"] != want["privacy"] {
		t.Fatalf("recorded %v, want %v", got, want)
	}
	// The flag is off: nothing queued for central billing.
	if _, ok, err := h.store.PendingSignupRecord(context.Background(), account, time.Now()); ok || err != nil {
		t.Fatalf("queued a sign-up record with central billing off (%v)", err)
	}
	// A second sign-in of the same account records nothing new.
	h.signIn(t, "user_signup_new")
	if again, _ := h.store.SignupAcceptances(context.Background(), account); len(again) != len(rows) || !again[0].RecordedAt.Equal(rows[0].RecordedAt) {
		t.Fatalf("a second sign-in changed the record: %+v", again)
	}
}

// An account that existed before (no acceptance on record) signs in as
// always, without one, and nothing is recorded for it.
func TestSignupExistingAccountSignsInWithoutAcceptance(t *testing.T) {
	h := newSignupHarness(t, nil)
	ctx := context.Background()
	old, err := h.store.PortalLogin(ctx, "workos", "user_signup_old", time.Hour, time.Now())
	if err != nil || !old.Created {
		t.Fatalf("seed account: %+v %v", old, err)
	}
	hc := newBrowser(t)
	state, resp := h.startFlowNoAccept(t, hc, "")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start = %d", resp.StatusCode)
	}
	cb := h.callback(t, hc, newCode("user_signup_old"), state)
	if cb.StatusCode != http.StatusSeeOther || cookieNamed(cb, devCookieName) == nil {
		t.Fatalf("existing account sign-in = %d %s", cb.StatusCode, readAll(cb))
	}
	if rows, err := h.store.SignupAcceptances(ctx, old.AccountID); err != nil || len(rows) != 0 {
		t.Fatalf("an existing account's sign-in recorded %v (%v)", rows, err)
	}
	// Signing in with the acceptance does not record one either.
	h.signIn(t, "user_signup_old")
	if rows, _ := h.store.SignupAcceptances(ctx, old.AccountID); len(rows) != 0 {
		t.Fatalf("recorded %v for an existing account", rows)
	}
}

// A sign-in that would create an account without the acceptance creates
// nothing: a browser goes to the sign-up page, another caller gets 403.
func TestSignupWithoutAcceptanceRefused(t *testing.T) {
	h := newSignupHarness(t, nil)
	ctx := context.Background()

	hc := newBrowser(t)
	state, _ := h.startFlowNoAccept(t, hc, "?return_to="+url.QueryEscape("/portal/settings"))
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/portal/auth/workos/callback?code="+url.QueryEscape(newCode("user_signup_none"))+"&state="+url.QueryEscape(state), nil)
	req.Header.Set("Accept", "text/html")
	cb, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(cb.Header.Get("Location"))
	if cb.StatusCode != http.StatusSeeOther || loc == nil || loc.Path != "/portal/sign-up" ||
		loc.Query().Get("signin_error") != "acceptance_required" || loc.Query().Get("return_to") != "/portal/settings" {
		t.Fatalf("browser refusal = %d %s", cb.StatusCode, cb.Header.Get("Location"))
	}
	if cookieNamed(cb, devCookieName) != nil {
		t.Fatal("a refused sign-up minted a session")
	}
	if _, err := h.store.AccountForIdentity(ctx, "workos", "user_signup_none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the refused sign-up left an account (%v)", err)
	}

	hc = newBrowser(t)
	state, _ = h.startFlowNoAccept(t, hc, "")
	cb = h.callback(t, hc, newCode("user_signup_none"), state)
	assertCode(t, cb, "acceptance_required")
	if cb.StatusCode != http.StatusForbidden {
		t.Fatalf("api refusal = %d", cb.StatusCode)
	}

	// Then the sign-up page's start (with the acceptance) creates it.
	_, _, account := h.signIn(t, "user_signup_none")
	if rows, _ := h.store.SignupAcceptances(ctx, account); len(rows) == 0 {
		t.Fatal("the accepted sign-up recorded nothing")
	}
}

// The start takes only the current list, and never on a step-up.
func TestSignupStartAcceptValidation(t *testing.T) {
	h := newSignupHarness(t, nil)
	for _, q := range []string{
		"?accept=" + url.QueryEscape("terms:2020-01-01,privacy:1"),
		"?accept=",
		"?accept=" + url.QueryEscape(api.SignupAccept()) + "&accept=" + url.QueryEscape(api.SignupAccept()),
	} {
		_, resp := h.startFlowNoAccept(t, newBrowser(t), q)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", q, resp.StatusCode)
		}
		assertCode(t, resp, "acceptance_outdated")
	}
	hc, _, _ := h.signIn(t, "user_signup_stepup")
	_, resp := h.startFlowNoAccept(t, hc, "?purpose=step_up&action=deletion&accept="+url.QueryEscape(api.SignupAccept()))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("step-up with accept: %d", resp.StatusCode)
	}

	// auth-config publishes the list and whether signals are kept.
	res, err := http.Get(h.srv.URL + "/portal/api/auth-config")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		SignupAccept    string                                      `json:"signup_accept"`
		SignupSignals   bool                                        `json:"signup_signals"`
		SignupDocuments []struct{ Doc, Version, Title, URL string } `json:"signup_documents"`
	}
	decode(t, res, &cfg)
	if cfg.SignupAccept != api.SignupAccept() || cfg.SignupSignals || len(cfg.SignupDocuments) == 0 {
		t.Fatalf("auth-config %+v", cfg)
	}
}
