package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/orgdeletion"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffdeletions_internal_test.go: the staff gate on the web twins of
// `staff credentials`, `deletions dry-run` and `deletions resume`, without
// Postgres (staffdeletions_test.go proves the store half): the resume is
// refused without a fresh passkey, the CSRF header, a same Origin or a
// reason, and reaches the store, with the staff member and the reason, only
// when all hold; the dry run and the passkey list write nothing.

// memDeletionStore adds the three store methods to the in-memory staff
// store, recording what reached them (under the embedded store's lock).
type memDeletionStore struct {
	*memStaffStore
	resumes []store.DeletionResume
	preview store.StaffOrgDeletionPreview
	creds   []store.StaffCredential
}

func (m *memDeletionStore) ResumeDeletion(_ context.Context, in store.DeletionResume) (store.ResumedDeletion, error) {
	m.memStaffStore.mu.Lock()
	defer m.memStaffStore.mu.Unlock()
	if in.RequestID != memBlockedRequest {
		return store.ResumedDeletion{}, store.ErrNotFound
	}
	m.resumes = append(m.resumes, in)
	// The real store writes this row in the resume's transaction.
	m.log(staffauth.Actor(in.StaffID), staffauth.VerbDeletionResumed, "deletion:"+in.RequestID, in.Reason, "ok", in.Now)
	return store.ResumedDeletion{Kind: "org", RequestID: in.RequestID, OrgID: memDeletionOrg, Step: "cancel_billing", State: "purging"}, nil
}

func (m *memDeletionStore) ReadStaffOrgDeletionPreview(_ context.Context, orgID string) (store.StaffOrgDeletionPreview, error) {
	if orgID != memDeletionOrg {
		return store.StaffOrgDeletionPreview{}, nil
	}
	return m.preview, nil
}

func (m *memDeletionStore) ListStaffCredentials(_ context.Context, staffID string) ([]store.StaffCredential, error) {
	if staffID != staffTestOps {
		return nil, store.ErrNotFound
	}
	return m.creds, nil
}

const (
	memDeletionOrg    = "44444444-5555-4666-8777-888888888888"
	memBlockedRequest = "55555555-6666-4777-8888-999999999999"
)

func newDeletionHarness(t *testing.T) (*staffHarness, *memDeletionStore) {
	t.Helper()
	h := newStaffHarness(t, StaffTestVerifier{}, "")
	used := h.clock.Now().Add(-time.Hour)
	m := &memDeletionStore{
		memStaffStore: h.mem,
		preview: store.StaffOrgDeletionPreview{
			Facts: orgdeletion.OrgFacts{
				Found: true, Kind: "team", Status: "pending_deletion", Gen: 2, HostID: "h1",
				Subscription: orgdeletion.Subscription{ID: store.StaffWithheldSubscriptionID, Status: "active"},
			},
			Request: &orgdeletion.OrgRequest{
				RequestID: memBlockedRequest, OrgID: memDeletionOrg, State: "blocked",
				Step: orgdeletion.StepCancelBilling, Origin: orgdeletion.OriginOwner, Attempts: 2,
			},
		},
		creds: []store.StaffCredential{
			{ID: []byte{0xab, 0xcd}, Label: "laptop", Transports: []string{"internal"}, AAGUID: []byte{9, 9}, SignCount: 7, CreatedAt: used, LastUsedAt: &used},
			{ID: []byte{0xef}, Label: "old key", CreatedAt: used, RevokedAt: &used},
		},
	}
	h.srv.staff.db = m
	return h, m
}

func TestStaffDeletionResumeGate(t *testing.T) {
	t.Parallel()
	h, m := newDeletionHarness(t)
	suppAuth, opsAuth := NewStaffTestAuthenticator(51), NewStaffTestAuthenticator(52)
	h.register(staffTestSupp, staffauth.RoleSupport, suppAuth)
	h.register(staffTestOps, staffauth.RoleOps, opsAuth)
	supp, suppCSRF := h.signIn(staffTestSupp, suppAuth, nil)
	ops, opsCSRF := h.signIn(staffTestOps, opsAuth, nil)
	path := "/staff/api/deletions/" + memBlockedRequest + "/resume"
	resume := func(c *http.Cookie, headers map[string]string, body any) (int, string) {
		rec := h.do(staffReq{method: "POST", path: path, cookies: []*http.Cookie{c}, headers: headers, body: body})
		code := ""
		if rec.Code != http.StatusOK {
			code = errCode(t, rec)
		}
		return rec.Code, code
	}
	good := map[string]any{"reason": "billing seam wired", "skip_deactivation_wait": true}
	for _, c := range []struct {
		name    string
		cookie  *http.Cookie
		headers map[string]string
		body    any
		code    string
	}{
		{"support", supp, map[string]string{headerStaffCSRF: suppCSRF}, good, staffauth.CodeForbiddenRole},
		{"no CSRF header", ops, nil, good, "csrf_failed"},
		{"wrong CSRF token", ops, map[string]string{headerStaffCSRF: "nope"}, good, "csrf_failed"},
		{"foreign Origin", ops, map[string]string{headerStaffCSRF: opsCSRF, "Origin": "https://evil.example"}, good, "origin_mismatch"},
		{"no reason", ops, map[string]string{headerStaffCSRF: opsCSRF}, map[string]any{"reason": "  "}, "reason_required"},
	} {
		if st, code := resume(c.cookie, c.headers, c.body); st == http.StatusOK || code != c.code {
			t.Errorf("%s: %d %s, want %s", c.name, st, code, c.code)
		}
	}
	// A passkey assertion older than the window is refused.
	h.clock.Advance(staffauth.FreshAssertionWindow + time.Second)
	if st, code := resume(ops, map[string]string{headerStaffCSRF: opsCSRF}, good); st != http.StatusForbidden || code != staffauth.CodeReauthRequired {
		t.Fatalf("stale passkey: %d %s, want 403 reauth_required", st, code)
	}
	if len(m.resumes) != 0 {
		t.Fatalf("a refused resume reached the store: %+v", m.resumes)
	}
	// Fresh again: it resumes, as the staff member, with the reason.
	ops, opsCSRF = h.signIn(staffTestOps, opsAuth, ops)
	if st, code := resume(ops, map[string]string{headerStaffCSRF: opsCSRF, "Origin": staffTestOrigin}, good); st != http.StatusOK {
		t.Fatalf("fresh resume: %d %s", st, code)
	}
	if len(m.resumes) != 1 || m.resumes[0].StaffID != staffTestOps || m.resumes[0].Reason != "billing seam wired" || !m.resumes[0].SkipWait ||
		!m.resumes[0].Now.Equal(h.clock.Now()) {
		t.Fatalf("resumes = %+v", m.resumes)
	}
	// Not blocked (or not an id): 404.
	for _, id := range []string{"66666666-7777-4888-8999-aaaaaaaaaaaa", "not-a-request"} {
		rec := h.do(staffReq{
			method: "POST", path: "/staff/api/deletions/" + id + "/resume", cookies: []*http.Cookie{ops},
			headers: map[string]string{headerStaffCSRF: opsCSRF}, body: good,
		})
		if rec.Code != http.StatusNotFound {
			t.Errorf("resume %s = %d %s, want 404", id, rec.Code, rec.Body)
		}
	}
	resumed, refused := 0, 0
	for _, a := range h.mem.actions {
		switch {
		case a.Verb == string(staffauth.VerbDeletionResumed) && a.Actor == staffauth.Actor(staffTestOps):
			resumed++
		case a.Verb == string(staffauth.VerbActionRefused) && a.Target == string(staffauth.ActionResumeDeletion):
			refused++
		}
	}
	if resumed != 1 || refused != 2 {
		t.Fatalf("log: %d resumed, %d refused, want 1 and 2 (support, stale)", resumed, refused)
	}
}

func TestStaffDeletionDryRunIsARead(t *testing.T) {
	t.Parallel()
	h, m := newDeletionHarness(t)
	auth := NewStaffTestAuthenticator(53)
	h.register(staffTestSupp, staffauth.RoleSupport, auth)
	supp, _ := h.signIn(staffTestSupp, auth, nil)
	before := len(h.mem.actions)
	// Stale is fine for a read.
	h.clock.Advance(staffauth.FreshAssertionWindow + time.Minute)
	rec := h.do(staffReq{method: "GET", path: "/staff/api/orgs/" + memDeletionOrg + "/deletion/dry-run", cookies: []*http.Cookie{supp}})
	if rec.Code != http.StatusOK {
		t.Fatalf("dry run = %d %s", rec.Code, rec.Body)
	}
	var p struct {
		Steps      []string `json:"steps"`
		WillCancel bool     `json:"will_cancel_subscription"`
		Sub        struct {
			Present bool `json:"present"`
		} `json:"subscription"`
		Request struct {
			RequestID string `json:"request_id"`
		} `json:"request"`
		Cooling int64 `json:"cooling_off_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	want := []string{"cancel_billing", "fence", "await_host", "finalize"}
	if strings.Join(p.Steps, ",") != strings.Join(want, ",") || !p.WillCancel || !p.Sub.Present || p.Request.RequestID != memBlockedRequest || p.Cooling <= 0 {
		t.Fatalf("dry run = %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), store.StaffWithheldSubscriptionID) || strings.Contains(rec.Body.String(), "billing_wired") {
		t.Fatalf("the dry run shows the placeholder id or a seam it cannot see: %s", rec.Body)
	}
	for _, org := range []string{"77777777-8888-4999-8aaa-bbbbbbbbbbbb", "nope"} {
		if rec := h.do(staffReq{method: "GET", path: "/staff/api/orgs/" + org + "/deletion/dry-run", cookies: []*http.Cookie{supp}}); rec.Code != http.StatusNotFound {
			t.Errorf("dry run of %s = %d, want 404", org, rec.Code)
		}
	}
	if len(m.resumes) != 0 || len(h.mem.actions) != before {
		t.Fatalf("the dry run wrote: %d resumes, %d log rows", len(m.resumes), len(h.mem.actions)-before)
	}
}

func TestStaffCredentialsAdminOnly(t *testing.T) {
	t.Parallel()
	h, _ := newDeletionHarness(t)
	adminAuth, opsAuth := NewStaffTestAuthenticator(54), NewStaffTestAuthenticator(55)
	h.register(staffTestAdmin, staffauth.RoleAdmin, adminAuth)
	h.register(staffTestOps, staffauth.RoleOps, opsAuth)
	admin, _ := h.signIn(staffTestAdmin, adminAuth, nil)
	ops, _ := h.signIn(staffTestOps, opsAuth, nil)
	path := "/staff/api/staff/" + staffTestOps + "/credentials"
	if rec := h.do(staffReq{method: "GET", path: path, cookies: []*http.Cookie{ops}}); rec.Code != http.StatusForbidden || errCode(t, rec) != staffauth.CodeForbiddenRole {
		t.Fatalf("ops = %d %s, want 403 forbidden_role", rec.Code, rec.Body)
	}
	rec := h.do(staffReq{method: "GET", path: path, cookies: []*http.Cookie{admin}})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin = %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, want := range []string{`"credential_id":"abcd"`, `"label":"laptop"`, `"active":1`, `"revoked_at":"`, `"last_used_at":"`} {
		if !strings.Contains(body, want) {
			t.Errorf("credentials lack %s: %s", want, body)
		}
	}
	for _, never := range []string{"aaguid", "sign_count", "public_key"} {
		if strings.Contains(body, never) {
			t.Errorf("credentials show %s: %s", never, body)
		}
	}
	if rec := h.do(staffReq{method: "GET", path: "/staff/api/staff/" + staffTestSupp + "/credentials", cookies: []*http.Cookie{admin}}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown staff member = %d, want 404", rec.Code)
	}
}
