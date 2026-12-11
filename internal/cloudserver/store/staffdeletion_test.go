package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/orgdeletion"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffdeletion_test.go: the staff console's deletion twins (T18.3b, cloud
// fork step F004) on PostgreSQL, AS THE STAFF ROLE: the dry run's facts read
// through sbci_staff_org_deletion_preview give the worker's dry run with the
// Paddle id withheld and write nothing, and ResumeDeletion clears exactly a
// blocked request with a deletion.resumed staff_actions row.

func TestStaffOrgDeletionDryRunAndResume(t *testing.T) {
	t.Parallel()
	f := newDelFixture(t)
	ctx := context.Background()
	staff, err := store.NewForRole(f.pool, store.RoleStaff)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO paddle_subscriptions (account_id, org_id, paddle_customer_id, paddle_subscription_id, plan_name, plan_version, status)
		VALUES ($1::uuid, $2::uuid, 'ctm_1', 'sub_live_1', 'team', 1, 'active')`, f.owner, f.org.OrgID); err != nil {
		t.Fatalf("seed a subscription: %v", err)
	}
	now := time.Now().Add(time.Minute)
	if _, err := f.api.OpenOrgDeletion(ctx, f.owner, f.org.OrgID, now.Add(orgdeletion.DefaultCoolingOff)); err != nil {
		t.Fatal(err)
	}
	unwired := f.driver(t, &now, nil, nil)
	runPass(t, unwired)
	now = now.Add(orgdeletion.DefaultCoolingOff + time.Minute)
	runPass(t, unwired)

	// The dry run: the staff read gives the worker's answer, the Paddle id
	// withheld and no requesting account, and changes nothing.
	var before string
	if err := f.pool.QueryRow(ctx, `SELECT row_to_json(r)::text FROM org_deletion_requests r WHERE org_id = $1::uuid`, f.org.OrgID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	facts, err := staff.ReadStaffOrgDeletionPreview(ctx, f.org.OrgID)
	if err != nil {
		t.Fatalf("staff preview read: %v", err)
	}
	if !facts.Facts.Found || facts.Facts.Subscription.ID != store.StaffWithheldSubscriptionID || facts.Facts.Subscription.Status != "active" ||
		facts.Request == nil || facts.Request.RequestedBy != "" || facts.Request.Step != orgdeletion.StepCancelBilling || facts.Request.State != orgdeletion.StateBlocked {
		t.Fatalf("staff facts = %+v (request %+v)", facts.Facts, facts.Request)
	}
	got, err := orgdeletion.DryRun(ctx, facts, f.org.OrgID, time.Time{}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	want, err := unwired.PreviewOrg(ctx, f.org.OrgID, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Steps, want.Steps) || got.WillCancelSubscription != want.WillCancelSubscription || !got.WillCancelSubscription ||
		got.Facts.Kind != want.Facts.Kind || got.Facts.Status != want.Facts.Status || got.Facts.Gen != want.Facts.Gen || got.Facts.HostID != want.Facts.HostID ||
		got.Request.RequestID != want.Request.RequestID || got.Request.Attempts != want.Request.Attempts {
		t.Fatalf("staff dry run = %+v, worker dry run = %+v", got, want)
	}
	var after string
	if err := f.pool.QueryRow(ctx, `SELECT row_to_json(r)::text FROM org_deletion_requests r WHERE org_id = $1::uuid`, f.org.OrgID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("the dry run changed the request:\n%s\n%s", before, after)
	}
	for _, org := range []string{"00000000-0000-4000-8000-000000000000", "not-a-uuid"} {
		if p, err := staff.ReadStaffOrgDeletionPreview(ctx, org); err != nil || p.Facts.Found || p.Request != nil {
			t.Errorf("preview of %q = %+v, %v; want no org", org, p, err)
		}
	}

	// The resume: a reason is required; it clears the block with a log row.
	id := want.Request.RequestID
	if _, err := staff.ResumeDeletion(ctx, store.DeletionResume{RequestID: id, Reason: "  ", Now: now}); err == nil {
		t.Fatal("a resume with no reason was accepted")
	}
	res, err := staff.ResumeDeletion(ctx, store.DeletionResume{RequestID: id, Reason: "billing seam wired", Now: now})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if res.Kind != "org" || res.OrgID != f.org.OrgID || res.Step != string(orgdeletion.StepCancelBilling) || res.State != orgdeletion.StatePurging {
		t.Fatalf("resumed = %+v", res)
	}
	var state string
	var attempts int
	if err := f.pool.QueryRow(ctx, `SELECT state, attempts FROM org_deletion_requests WHERE request_id = $1::uuid AND blocked_reason IS NULL AND step_entered_at = $2`, id, now.UTC()).
		Scan(&state, &attempts); err != nil || state != orgdeletion.StatePurging || attempts != 0 {
		t.Fatalf("request after resume: %s %d %v", state, attempts, err)
	}
	var actor, target, reason string
	if err := f.pool.QueryRow(ctx, `SELECT actor, target, reason FROM staff_actions WHERE verb = 'deletion.resumed' AND org_id = $1::uuid`, f.org.OrgID).
		Scan(&actor, &target, &reason); err != nil || actor != "operator" || target != "deletion:"+id || reason != "billing seam wired" {
		t.Fatalf("staff_actions row: %s %s %s %v", actor, target, reason, err)
	}
	for _, again := range []string{id, "not-a-uuid", "00000000-0000-4000-8000-000000000000"} {
		if _, err := staff.ResumeDeletion(ctx, store.DeletionResume{RequestID: again, Reason: "again", Now: now}); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("resume %q = %v, want ErrNotFound (nothing blocked)", again, err)
		}
	}
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM staff_actions WHERE verb = 'deletion.resumed'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("deletion.resumed rows = %d (%v), want 1", n, err)
	}
}

// TestStaffResumeFollowupSkipsTheDeactivationWait: a blocked account
// follow-up runs again, moved past await_deactivate only when asked, and the
// log row names the staff member.
func TestStaffResumeFollowupSkipsTheDeactivationWait(t *testing.T) {
	t.Parallel()
	f := newDelFixture(t)
	ctx := context.Background()
	staff, err := store.NewForRole(f.pool, store.RoleStaff)
	if err != nil {
		t.Fatal(err)
	}
	var staffID string
	if err := f.pool.QueryRow(ctx, `INSERT INTO staff_users (display_name, staff_role) VALUES ('Ops One', 'ops') RETURNING staff_id::text`).Scan(&staffID); err != nil {
		t.Fatalf("seed staff: %v", err)
	}
	seed := func(id string) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, `INSERT INTO account_deletion_followups (request_id, account_id, step, state, blocked_reason, attempts, last_error_class)
			VALUES ($1::uuid, $2::uuid, 'await_deactivate', 'blocked', 'deactivation_overdue', 3, 'host:overdue')`, id, f.member); err != nil {
			t.Fatalf("seed follow-up: %v", err)
		}
	}
	const keep, skip = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"
	seed(keep)
	seed(skip)
	now := time.Now().UTC().Truncate(time.Second)
	for id, want := range map[string]string{keep: "await_deactivate", skip: "delete_identity"} {
		res, err := staff.ResumeDeletion(ctx, store.DeletionResume{RequestID: id, SkipWait: id == skip, StaffID: staffID, Reason: "host is back", Now: now})
		if err != nil || res.Kind != "account" || res.Step != want || res.State != "running" || res.OrgID != "" {
			t.Fatalf("resume %s = %+v, %v; want step %s", id, res, err, want)
		}
		var step, state string
		var attempts int
		if err := f.pool.QueryRow(ctx, `SELECT step, state, attempts FROM account_deletion_followups WHERE request_id = $1::uuid AND blocked_reason IS NULL AND last_error_class IS NULL`, id).
			Scan(&step, &state, &attempts); err != nil || step != want || state != "running" || attempts != 0 {
			t.Fatalf("follow-up %s after resume: %s %s %d %v", id, step, state, attempts, err)
		}
	}
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM staff_actions WHERE verb = 'deletion.resumed' AND actor = $1 AND subject_staff_id = $2::uuid AND org_id IS NULL`,
		"staff:"+staffID, staffID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("staff deletion.resumed rows = %d (%v), want 2", n, err)
	}
}
