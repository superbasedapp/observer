package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// TestStaffDeletionTwinsWithPostgres covers the web twins of `staff
// credentials`, `deletions dry-run` and `deletions resume` over Postgres
// through the staff process's own login (sbci_staff, cloud fork step F004):
// admin lists a member's passkeys and support is refused them; support reads
// the dry run, which changes nothing and withholds the Paddle id; support is
// refused the resume, ops resumes with a reason, and the log has the row.
func TestStaffDeletionTwinsWithPostgres(t *testing.T) {
	t.Parallel()
	h := newStaffPGHarness(t)
	ctx := context.Background()
	_, _, admin, _ := h.staff(staffauth.RoleAdmin, api.NewStaffTestAuthenticator(81))
	opsID, _, ops, opsCSRF := h.staff(staffauth.RoleOps, api.NewStaffTestAuthenticator(82))
	_, _, supp, suppCSRF := h.staff(staffauth.RoleSupport, api.NewStaffTestAuthenticator(83))

	// Passkeys: admin only; public facts only.
	creds := h.do("GET", "/staff/api/staff/"+opsID+"/credentials", nil, []*http.Cookie{admin}, nil)
	if creds.Code != http.StatusOK || !strings.Contains(creds.Body.String(), `"active":1`) || !strings.Contains(creds.Body.String(), `"credential_id":"`) ||
		strings.Contains(creds.Body.String(), "public_key") || strings.Contains(creds.Body.String(), "aaguid") {
		t.Fatalf("admin credentials = %d %s", creds.Code, creds.Body)
	}
	if rec := h.do("GET", "/staff/api/staff/"+opsID+"/credentials", nil, []*http.Cookie{supp}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("support credentials = %d %s, want 403", rec.Code, rec.Body)
	}
	for _, id := range []string{"00000000-0000-4000-8000-000000000000", "nope"} {
		if rec := h.do("GET", "/staff/api/staff/"+id+"/credentials", nil, []*http.Cookie{admin}, nil); rec.Code != http.StatusNotFound {
			t.Errorf("credentials of %s = %d %s, want 404", id, rec.Code, rec.Body)
		}
	}

	// A team org whose deletion blocked at cancel_billing.
	var owner string
	if err := h.pool.QueryRow(ctx, `INSERT INTO accounts DEFAULT VALUES RETURNING account_id::text`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	o, err := mustAPIStore(t, h.pool).ProvisionOrg(ctx, owner, store.ProvisionOrgInput{Kind: store.OrgTeam, Slug: "deltwin", DisplayName: "deltwin", Tenancy: store.TenancyManaged})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO paddle_subscriptions (account_id, org_id, paddle_customer_id, paddle_subscription_id, plan_name, plan_version, status)
		VALUES ($1::uuid, $2::uuid, 'ctm_1', 'sub_secret_1', 'team', 1, 'active')`, owner, o.OrgID); err != nil {
		t.Fatal(err)
	}
	var reqID string
	if err := h.pool.QueryRow(ctx, `INSERT INTO org_deletion_requests (org_id, requested_by, state, blocked_reason, step, attempts, last_error_class)
		VALUES ($1::uuid, $2::uuid, 'blocked', 'billing_seam_unwired', 'cancel_billing', 2, 'billing:transport') RETURNING request_id::text`, o.OrgID, owner).Scan(&reqID); err != nil {
		t.Fatal(err)
	}

	// The dry run: read only, no Paddle id, no requesting account.
	var before string
	if err := h.pool.QueryRow(ctx, `SELECT row_to_json(r)::text FROM org_deletion_requests r WHERE request_id = $1::uuid`, reqID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	dry := h.do("GET", "/staff/api/orgs/"+o.OrgID+"/deletion/dry-run", nil, []*http.Cookie{supp}, nil)
	if dry.Code != http.StatusOK {
		t.Fatalf("dry run = %d %s", dry.Code, dry.Body)
	}
	var p struct {
		WillCancel bool `json:"will_cancel_subscription"`
		Sub        struct {
			Present bool   `json:"present"`
			Status  string `json:"status"`
		} `json:"subscription"`
		Request *struct {
			RequestID string `json:"request_id"`
			Step      string `json:"step"`
			State     string `json:"state"`
		} `json:"request"`
		Steps []string `json:"steps"`
	}
	if err := json.Unmarshal(dry.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if !p.WillCancel || !p.Sub.Present || p.Sub.Status != "active" || p.Request == nil || p.Request.RequestID != reqID ||
		p.Request.Step != "cancel_billing" || p.Request.State != "blocked" || len(p.Steps) == 0 || p.Steps[0] != "cancel_billing" {
		t.Fatalf("dry run = %s", dry.Body)
	}
	if strings.Contains(dry.Body.String(), "sub_secret_1") || strings.Contains(dry.Body.String(), owner) {
		t.Fatalf("the dry run leaks the Paddle id or the requesting account: %s", dry.Body)
	}
	var after string
	if err := h.pool.QueryRow(ctx, `SELECT row_to_json(r)::text FROM org_deletion_requests r WHERE request_id = $1::uuid`, reqID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("the dry run changed the request:\n%s\n%s", before, after)
	}
	if rec := h.do("GET", "/staff/api/orgs/00000000-0000-4000-8000-000000000000/deletion/dry-run", nil, []*http.Cookie{supp}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("dry run of no org = %d %s, want 404", rec.Code, rec.Body)
	}

	// The resume: support is refused; ops needs a reason; then it resumes.
	path := "/staff/api/deletions/" + reqID + "/resume"
	if rec := h.do("POST", path, map[string]any{"reason": "x"}, []*http.Cookie{supp}, map[string]string{"X-SBCI-Staff-CSRF": suppCSRF}); rec.Code != http.StatusForbidden {
		t.Fatalf("support resume = %d %s, want 403", rec.Code, rec.Body)
	}
	opsH := map[string]string{"X-SBCI-Staff-CSRF": opsCSRF}
	if rec := h.do("POST", path, map[string]any{"reason": " "}, []*http.Cookie{ops}, opsH); rec.Code != http.StatusBadRequest {
		t.Fatalf("resume with no reason = %d %s, want 400", rec.Code, rec.Body)
	}
	res := h.do("POST", path, map[string]any{"reason": "billing seam wired"}, []*http.Cookie{ops}, opsH)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"state":"purging"`) || !strings.Contains(res.Body.String(), `"kind":"org"`) {
		t.Fatalf("resume = %d %s", res.Code, res.Body)
	}
	var state string
	if err := h.pool.QueryRow(ctx, `SELECT state FROM org_deletion_requests WHERE request_id = $1::uuid AND blocked_reason IS NULL AND attempts = 0`, reqID).Scan(&state); err != nil || state != "purging" {
		t.Fatalf("request after resume: %s %v", state, err)
	}
	if rec := h.do("POST", path, map[string]any{"reason": "again"}, []*http.Cookie{ops}, opsH); rec.Code != http.StatusNotFound {
		t.Fatalf("second resume = %d %s, want 404", rec.Code, rec.Body)
	}
	var actor, target string
	if err := h.pool.QueryRow(ctx, `SELECT actor, target FROM staff_actions WHERE verb = 'deletion.resumed' AND org_id = $1::uuid AND reason = 'billing seam wired'`, o.OrgID).
		Scan(&actor, &target); err != nil || actor != staffauth.Actor(opsID) || target != "deletion:"+reqID {
		t.Fatalf("staff_actions row: %s %s %v", actor, target, err)
	}
	log := h.do("GET", "/staff/api/log?limit=100", nil, []*http.Cookie{ops}, nil)
	if !strings.Contains(log.Body.String(), `"target":"deletions.resume"`) {
		t.Errorf("log lacks support's refused resume: %s", log.Body)
	}

	// The console shows the screens.
	feat := h.do("GET", "/staff/api/features", nil, []*http.Cookie{admin}, nil)
	for _, f := range []string{`"staff_credentials":true`, `"deletion_dry_run":true`, `"deletion_resume":true`} {
		if !strings.Contains(feat.Body.String(), f) {
			t.Errorf("features lack %s: %s", f, feat.Body)
		}
	}
}
