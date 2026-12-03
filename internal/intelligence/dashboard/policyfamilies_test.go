package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/govern"
)

// fakePolicyFamilies records decide calls; it never touches a file.
type fakePolicyFamilies struct {
	decided []PolicyFamilyRequest
}

func (f *fakePolicyFamilies) Status(context.Context) (PolicyFamiliesStatus, error) {
	return PolicyFamiliesStatus{
		Class: "owner", ConfigPath: "/h/.observer/config.toml",
		Families: []PolicyFamilyRow{{Family: "admission.input", Published: true, PublishedVersion: 4, State: "not_accepted", Pending: "accept_enforce"}},
	}, nil
}

func (f *fakePolicyFamilies) Decide(_ context.Context, req PolicyFamilyRequest) (PolicyFamilyResult, error) {
	if req.Family == "bad.family" {
		return PolicyFamilyResult{}, fmt.Errorf("%w: unknown policy family", dashapi.ErrPolicyFamilyRequest)
	}
	f.decided = append(f.decided, req)
	return PolicyFamilyResult{Changed: true, Families: []string{req.Family}, AppliesLive: true}, nil
}

func policyFamiliesServer(t *testing.T, svc PolicyFamiliesService) *Server {
	t.Helper()
	dir := t.TempDir()
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(dir, "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	s, err := New(Options{DB: database, ConfigPath: filepath.Join(dir, "config.toml"), PolicyFamilies: svc})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPolicyFamiliesRoutes(t *testing.T) {
	fake := &fakePolicyFamilies{}
	s := policyFamiliesServer(t, fake)

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/enrolment/policy-families", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Token  string               `json:"confirm_token"`
		Status PolicyFamiliesStatus `json:"status"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Token == "" || body.Status.Class != "owner" || len(body.Status.Families) != 1 {
		t.Fatalf("status body %+v", body)
	}
	var ck *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == remoteConfirmCookie {
			ck = c
		}
	}
	if ck == nil {
		t.Fatal("no confirm cookie")
	}

	const path = "/api/enrolment/policy-families/decide"
	if rr := shellWrapPost(s, path, `{"action":"accept","family":"admission.input","enforce":true}`, "", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("decide without the confirm token: %d", rr.Code)
	}
	if len(fake.decided) != 0 {
		t.Fatal("a refused request reached the service")
	}
	rr = shellWrapPost(s, path, `{"action":"accept","family":"admission.input","enforce":true}`, body.Token, ck)
	if rr.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", rr.Code, rr.Body.String())
	}
	if len(fake.decided) != 1 || !fake.decided[0].Enforce || fake.decided[0].Family != "admission.input" {
		t.Fatalf("service saw %+v", fake.decided)
	}
	var res PolicyFamilyResult
	if err := json.NewDecoder(rr.Body).Decode(&res); err != nil || !res.Changed || !res.AppliesLive {
		t.Fatalf("result %+v %v", res, err)
	}
	if rr := shellWrapPost(s, path, `{"action":"accept","family":"bad.family"}`, body.Token, ck); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad family: %d %s", rr.Code, rr.Body.String())
	}
}

func TestPolicyFamiliesRoutesNotWired(t *testing.T) {
	s := policyFamiliesServer(t, nil)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/enrolment/policy-families", nil))
	if rr.Code != http.StatusNotImplemented {
		t.Fatalf("got %d", rr.Code)
	}
}

// lockProbePolicyFamilies is a service that checks, inside Decide, that the
// route does not hold the config write lock (the service takes it itself,
// so holding it here would deadlock the real service).
type lockProbePolicyFamilies struct {
	fakePolicyFamilies
	heldDuringDecide bool
}

func (f *lockProbePolicyFamilies) Decide(ctx context.Context, req PolicyFamilyRequest) (PolicyFamilyResult, error) {
	if config.WriteLock().TryLock() {
		config.WriteLock().Unlock()
	} else {
		f.heldDuringDecide = true
	}
	return f.fakePolicyFamilies.Decide(ctx, req)
}

// TestPolicyFamiliesDeclineIsNeverPinnable (review finding 5): an
// organization that pins the enrolment Settings section read-only refuses an
// accept, but a decline (withdrawing consent) always goes through. The route
// also leaves the config write lock to the service (finding 6).
func TestPolicyFamiliesDeclineIsNeverPinnable(t *testing.T) {
	// "enrolment" is on the unhideable floor, so pin a section an
	// organization can pin to exercise the check.
	prev := policyFamiliesSettingsSection
	policyFamiliesSettingsSection = "guard"
	t.Cleanup(func() { policyFamiliesSettingsSection = prev })
	fake := &lockProbePolicyFamilies{}
	dir := t.TempDir()
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(dir, "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	eff := govern.Effective{
		Active: true, State: govern.StateApplied, Version: 2,
		ReadOnlySettings: []string{policyFamiliesSettingsSection},
	}
	s, err := New(Options{
		DB: database, ConfigPath: filepath.Join(dir, "config.toml"), PolicyFamilies: fake,
		Governance: func(context.Context) govern.Effective { return eff },
	})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/enrolment/policy-families", nil))
	var body struct {
		Token string `json:"confirm_token"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	var ck *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == remoteConfirmCookie {
			ck = c
		}
	}
	const path = "/api/enrolment/policy-families/decide"
	cases := []struct {
		body string
		want int
	}{
		{`{"action":"accept","family":"admission.input","enforce":true}`, http.StatusConflict},
		{`{"action":"accept","published":true}`, http.StatusConflict},
		{`{"action":"decline","family":"admission.input"}`, http.StatusOK},
		{`{"action":"decline","published":true,"remove_auto_accepted":true}`, http.StatusOK},
	}
	for _, tc := range cases {
		if rr := shellWrapPost(s, path, tc.body, body.Token, ck); rr.Code != tc.want {
			t.Errorf("%s: got %d %s, want %d", tc.body, rr.Code, rr.Body.String(), tc.want)
		}
	}
	if len(fake.decided) != 2 || fake.decided[0].Action != "decline" || !fake.decided[1].RemoveAutoAccepted {
		t.Fatalf("service saw %+v, want the two declines", fake.decided)
	}
	if fake.heldDuringDecide {
		t.Fatal("the route held the config write lock around Decide")
	}
}
