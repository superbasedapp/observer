package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// tablePriv reports whether role holds priv on table (deployed-grant
// introspection, mirroring plans_test.go's has_table_privilege pattern).
func tablePriv(t *testing.T, pool *pgxpool.Pool, role, table, priv string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(),
		`SELECT has_table_privilege($1, $2, $3)`, role, table, priv).Scan(&ok); err != nil {
		t.Fatalf("has_table_privilege(%s,%s,%s): %v", role, table, priv, err)
	}
	return ok
}

// columnPriv reports whether role holds priv on a specific COLUMN of table
// (has_column_privilege). Used to pin the worker's column-level UPDATE on
// analysis_results (migration 0018): it may flip superseded/superseded_by but
// not rewrite a result body.
func columnPriv(t *testing.T, pool *pgxpool.Pool, role, table, column, priv string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(),
		`SELECT has_column_privilege($1, $2, $3, $4)`, role, table, column, priv).Scan(&ok); err != nil {
		t.Fatalf("has_column_privilege(%s,%s,%s,%s): %v", role, table, column, priv, err)
	}
	return ok
}

// tableLevelPriv reports whether role holds priv at TABLE level, ignoring any
// column-level grant. has_table_privilege alone is not enough for that
// distinction on every privilege, so this reads the catalog view that lists
// table-level grants only — used to pin that sbci_worker's accounts UPDATE
// (migration 0040, CLOUD-RBAC-1) stayed COLUMN-level.
func tableLevelPriv(t *testing.T, pool *pgxpool.Pool, role, table, priv string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(bool_or(privilege_type = $3), false)
		   FROM information_schema.table_privileges
		  WHERE grantee = $1 AND table_name = $2`, role, table, priv).Scan(&ok); err != nil {
		t.Fatalf("table_privileges(%s,%s,%s): %v", role, table, priv, err)
	}
	return ok
}

// funcPriv reports whether role holds EXECUTE on the function identified by its
// signature (e.g. "sbci_lease_next_job(text, timestamptz, text[], int)").
func funcPriv(t *testing.T, pool *pgxpool.Pool, role, signature string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(),
		`SELECT has_function_privilege($1, $2, 'EXECUTE')`, role, signature).Scan(&ok); err != nil {
		t.Fatalf("has_function_privilege(%s,%s): %v", role, signature, err)
	}
	return ok
}

// TestRoleSplitDeployedGrants pins the POSITIVE grant matrix: each application
// role holds the privileges its runtime paths need (migration 0015).
func TestRoleSplitDeployedGrants(t *testing.T) {
	pool := cloudtestpg.NewDB(t)

	// sbci_api: auth bootstrap, submit/enqueue, results read, deletion tombstone.
	apiHas := []struct{ table, priv string }{
		{"browser_sessions", "INSERT"},
		{"auth_transactions", "INSERT"},
		{"analysis_jobs", "INSERT"},
		{"analysis_results", "SELECT"},
		{"analysis_results", "UPDATE"}, // deletion tombstone (see correction note)
		{"evidence_objects", "INSERT"},
		{"evidence_blobs", "INSERT"},
		{"portal_consent_choices", "INSERT"},
		{"provider_attestations", "INSERT"}, // admission gate records at enqueue
		{"structural_snapshots", "INSERT"},
		{"result_revisions", "INSERT"},        // W6c: the correction append (0018)
		{"result_revisions", "UPDATE"},        // W6c: the deletion tombstone
		{"result_revisions", "SELECT"},        // W6c: ETag + Sessions detail
		{"account_profiles", "INSERT"},        // 0033: the sign-in leg upserts the display identity
		{"account_profiles", "UPDATE"},        // 0033: ON CONFLICT DO UPDATE on every re-login
		{"account_profiles", "SELECT"},        // 0033: the /portal/api/session bootstrap reads it
		{"account_verified_emails", "INSERT"}, // 0074: the WorkOS sign-in leg records the provider's address (A4)
		{"account_verified_emails", "UPDATE"}, // 0074: refreshed on every sign-in
		{"account_verified_emails", "DELETE"}, // 0074: cleared when a sign-in carries no usable address
		{"account_verified_emails", "SELECT"}, // 0074: the OIDC issuer reads it
		{"sbci_migrations", "SELECT"},         // 0036: /healthz schema block + schema-check on the service DSN
		{"budget_pool_spend", "SELECT"},       // 0044: the reservation's spend-ceiling check
		{"telemetry_installs", "INSERT"},      // fork-track F001 (was 0045, 0155, 0160): pseudonymous telemetry exchange
		{"telemetry_tokens", "INSERT"},
		{"telemetry_pop_replay", "INSERT"},
		{"telemetry_events", "INSERT"},
		{"telemetry_events", "DELETE"}, // fork-track F001 (was 0045, 0155, 0160): self-delete + retention sweep
	}
	for _, c := range apiHas {
		if !tablePriv(t, pool, "sbci_api", c.table, c.priv) {
			t.Errorf("sbci_api MISSING %s on %s", c.priv, c.table)
		}
	}
	if !tablePriv(t, pool, "sbci_app", "sbci_migrations", "SELECT") {
		t.Error("sbci_app MISSING SELECT on sbci_migrations (0036)")
	}
	if !funcPriv(t, pool, "sbci_api", "sbci_introspect_token(text)") {
		t.Error("sbci_api MISSING EXECUTE on sbci_introspect_token")
	}
	if !funcPriv(t, pool, "sbci_api", "sbci_introspect_browser_session(text)") {
		t.Error("sbci_api MISSING EXECUTE on sbci_introspect_browser_session")
	}
	if !funcPriv(t, pool, "sbci_api", "sbci_sweep_expired_pop_replay(timestamptz)") {
		t.Error("sbci_api MISSING EXECUTE on sbci_sweep_expired_pop_replay")
	}

	// sbci_worker: lease, run, write result, purge evidence, record attestation.
	workerHas := []struct{ table, priv string }{
		{"analysis_jobs", "SELECT"},
		{"analysis_jobs", "UPDATE"},
		{"analysis_results", "INSERT"},
		{"analysis_results", "SELECT"}, // RETURNING id needs SELECT on the column
		{"usage_reservations", "UPDATE"},
		{"usage_cycles", "UPDATE"},
		{"budget_pools", "UPDATE"},
		{"analysis_usage_ledger", "INSERT"},
		{"evidence_objects", "UPDATE"},
		{"evidence_blobs", "DELETE"},
		{"provider_attestations", "INSERT"},
		{"dialect_verification_records", "SELECT"},
		// 0040 (CLOUD-RBAC-1): the digest COMPLETION path's ensureProjectTx
		// (store/evidence.go) does INSERT ... ON CONFLICT DO UPDATE ...
		// RETURNING id on cloud_projects under the worker role. RLS-confined
		// (cloud_projects is in 0004's tenant_tables array).
		{"cloud_projects", "SELECT"},
		{"cloud_projects", "INSERT"},
		{"cloud_projects", "UPDATE"},
		// 0040: the digest SUBMIT path's read side.
		{"cloud_sessions", "SELECT"},
		{"account_plans", "SELECT"},
		{"plans", "SELECT"},
		// 0044 (T-946): read the ceiling, add each job's provider cost.
		{"budget_pool_spend", "SELECT"},
		{"budget_pool_spend", "INSERT"},
		{"budget_pool_spend", "UPDATE"},
	}
	for _, c := range workerHas {
		if !tablePriv(t, pool, "sbci_worker", c.table, c.priv) {
			t.Errorf("sbci_worker MISSING %s on %s", c.priv, c.table)
		}
	}
	if !funcPriv(t, pool, "sbci_worker", "sbci_lease_next_job(text, timestamptz, text[], int)") {
		t.Error("sbci_worker MISSING EXECUTE on sbci_lease_next_job")
	}
	// W6c (0018): the worker's regeneration supersede path needs a column-level
	// UPDATE on exactly the two supersede columns — no more.
	if !columnPriv(t, pool, "sbci_worker", "analysis_results", "superseded", "UPDATE") {
		t.Error("sbci_worker MISSING UPDATE on analysis_results.superseded (regeneration supersede path)")
	}
	if !columnPriv(t, pool, "sbci_worker", "analysis_results", "superseded_by", "UPDATE") {
		t.Error("sbci_worker MISSING UPDATE on analysis_results.superseded_by (regeneration supersede path)")
	}
	// 0040 (CLOUD-RBAC-1): SubmitDigestJob's FE4 deletion fence takes a
	// `SELECT status FROM accounts ... FOR UPDATE` row lock, and PostgreSQL
	// requires UPDATE on at least one column to take that lock. accounts has
	// NO RLS, so the grant is deliberately column-level on updated_at only —
	// the negative half of this pin is in TestRoleSplitLeastPrivilege.
	if !columnPriv(t, pool, "sbci_worker", "accounts", "updated_at", "UPDATE") {
		t.Error("sbci_worker MISSING UPDATE on accounts.updated_at (0040: the FE4 FOR UPDATE row lock)")
	}

	// Both application roles must EXECUTE sbci_current_account (the RLS helper) —
	// without it every tenant read/write fails inside the policy.
	if !funcPriv(t, pool, "sbci_api", "sbci_current_account()") {
		t.Error("sbci_api MISSING EXECUTE on sbci_current_account (RLS policy helper)")
	}
	if !funcPriv(t, pool, "sbci_worker", "sbci_current_account()") {
		t.Error("sbci_worker MISSING EXECUTE on sbci_current_account (RLS policy helper)")
	}
}

// TestRoleSplitLeastPrivilege pins the NEGATIVE matrix: each role is DENIED the
// other's exclusive objects, so a defect in one process cannot act as the other.
func TestRoleSplitLeastPrivilege(t *testing.T) {
	pool := cloudtestpg.NewDB(t)

	// api may NOT lease jobs and may NOT write model results.
	if funcPriv(t, pool, "sbci_api", "sbci_lease_next_job(text, timestamptz, text[], int)") {
		t.Error("sbci_api holds EXECUTE on sbci_lease_next_job; leasing is the worker's alone")
	}
	if tablePriv(t, pool, "sbci_api", "analysis_results", "INSERT") {
		t.Error("sbci_api holds INSERT on analysis_results; only the worker writes results")
	}

	// worker may NOT mint browser sessions / auth transactions / portal consent,
	// and may NOT tombstone (UPDATE) a result.
	if tablePriv(t, pool, "sbci_worker", "browser_sessions", "INSERT") {
		t.Error("sbci_worker holds INSERT on browser_sessions; that is an api-only path")
	}
	if tablePriv(t, pool, "sbci_worker", "auth_transactions", "INSERT") {
		t.Error("sbci_worker holds INSERT on auth_transactions; that is an api-only path")
	}
	if tablePriv(t, pool, "sbci_worker", "portal_consent_choices", "INSERT") {
		t.Error("sbci_worker holds INSERT on portal_consent_choices; that is an api-only path")
	}
	// 0033: a job runner never needs to know who the developer is. The display
	// identity is the one table holding a plain-text email, so the worker must
	// hold NOTHING on it — not even SELECT.
	if tablePriv(t, pool, "sbci_worker", "account_profiles", "SELECT") ||
		tablePriv(t, pool, "sbci_worker", "account_profiles", "INSERT") {
		t.Error("sbci_worker holds a grant on account_profiles; the developer's email is never a worker-plane read")
	}
	if tablePriv(t, pool, "sbci_worker", "account_verified_emails", "SELECT") ||
		tablePriv(t, pool, "sbci_worker", "account_verified_emails", "INSERT") {
		t.Error("sbci_worker holds a grant on account_verified_emails (0074); the developer's email is never a worker-plane read")
	}
	// The worker holds a COLUMN-level UPDATE on analysis_results (superseded,
	// superseded_by — the W6c regeneration supersede path, migration 0018), so
	// has_table_privilege(...,'UPDATE') is now true; the invariant that matters
	// is that it still cannot rewrite a result BODY or the ETag counter.
	if columnPriv(t, pool, "sbci_worker", "analysis_results", "result", "UPDATE") {
		t.Error("sbci_worker holds UPDATE on analysis_results.result; a worker must never rewrite a result body")
	}
	if columnPriv(t, pool, "sbci_worker", "analysis_results", "correction_seq", "UPDATE") {
		t.Error("sbci_worker holds UPDATE on analysis_results.correction_seq; the ETag counter is an api-plane column")
	}
	if tablePriv(t, pool, "sbci_worker", "result_revisions", "INSERT") ||
		tablePriv(t, pool, "sbci_worker", "result_revisions", "SELECT") {
		t.Error("sbci_worker holds a grant on result_revisions; user corrections are an api-plane path")
	}

	// 0040 (CLOUD-RBAC-1): the worker's accounts UPDATE must stay COLUMN-level
	// on updated_at. accounts is a SYSTEM table with NO row-level security
	// (0004_rls_grants.sql lists it under "System (non-RLS) control-plane
	// tables"), so a table-level UPDATE grant here would be an unrestricted
	// all-column, ALL-ROWS write grant for the worker plane — the one grant in
	// the split-role matrix no tenant policy would confine.
	if tableLevelPriv(t, pool, "sbci_worker", "accounts", "UPDATE") {
		t.Error("sbci_worker holds TABLE-level UPDATE on accounts; 0040 grants only the " +
			"updated_at column because accounts has no RLS (CLOUD-RBAC-1)")
	}
	if tableLevelPriv(t, pool, "sbci_worker", "accounts", "INSERT") ||
		tableLevelPriv(t, pool, "sbci_worker", "accounts", "DELETE") {
		t.Error("sbci_worker holds INSERT/DELETE on accounts; account lifecycle is an api/app path")
	}
	// And accounts must STAY non-RLS-but-narrowly-granted rather than quietly
	// becoming RLS-enabled, which would change what the reasoning above is
	// based on. If a future migration enables RLS on accounts, revisit the
	// CLOUD-RBAC-1 ledger row and this comment together.
	var accountsRLS bool
	if err := pool.QueryRow(context.Background(),
		`SELECT relrowsecurity FROM pg_class WHERE relname = 'accounts'`).Scan(&accountsRLS); err != nil {
		t.Fatalf("read pg_class.relrowsecurity for accounts: %v", err)
	}
	if accountsRLS {
		t.Error("accounts now has ROW LEVEL SECURITY enabled — CLOUD-RBAC-1's reasoning " +
			"(and 0040's header comment) assume it does NOT; revisit both")
	}

	// worker must NOT run the auth-bootstrap introspect lookups.
	if funcPriv(t, pool, "sbci_worker", "sbci_introspect_token(text)") {
		t.Error("sbci_worker holds EXECUTE on sbci_introspect_token; that is an api-only bootstrap")
	}

	// api reads control-plane state at admission but NEVER mutates it — the
	// route/kill-switch writers are operator/prove paths (sbci_app). A
	// compromised front-door must not be able to flip a route binding or a
	// kill switch, so the api role is SELECT-only on both.
	if tablePriv(t, pool, "sbci_api", "route_registry", "UPDATE") {
		t.Error("sbci_api holds UPDATE on route_registry; the api only resolves routes — route mutation is an operator/prove path")
	}
	if tablePriv(t, pool, "sbci_api", "kill_switches", "UPDATE") {
		t.Error("sbci_api holds UPDATE on kill_switches; the api only reads the kill switch — mutation is an operator path")
	}
	if tablePriv(t, pool, "sbci_api", "kill_switches", "INSERT") {
		t.Error("sbci_api holds INSERT on kill_switches; the api only reads the kill switch")
	}
}

// TestRoleSplitRoleAttributes pins that all three new roles are NOLOGIN +
// NOBYPASSRLS, mirroring store_test.go's sbci_app assertion — the whole tenancy
// model assumes an application role cannot bypass RLS.
func TestRoleSplitRoleAttributes(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	ctx := context.Background()
	for _, role := range []string{"sbci_api", "sbci_worker", "sbci_aggregator"} {
		var canLogin, bypass, super bool
		if err := pool.QueryRow(ctx,
			`SELECT rolcanlogin, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = $1`,
			role).Scan(&canLogin, &bypass, &super); err != nil {
			t.Fatalf("read %s attrs: %v", role, err)
		}
		if canLogin {
			t.Errorf("%s must be NOLOGIN", role)
		}
		if bypass {
			t.Errorf("%s must be NOBYPASSRLS", role)
		}
		if super {
			t.Errorf("%s must not be superuser", role)
		}
	}
}

// TestRoleSplitAggregatorHasNoCrossTenantExecute pins the W5-not-yet-wired
// state: sbci_aggregator exists but holds EXECUTE on NONE of the cross-tenant
// SECURITY DEFINER functions (the ones REVOKEd from PUBLIC — lease, the auth
// introspects, identity-link, and the sweeps). The W5 cross-tenant aggregation
// function + its EXECUTE grant land in the W5 migration, not 0015.
//
// sbci_current_account() is deliberately EXCLUDED: it is the RLS context helper
// (it grants no cross-tenant access), and the aggregator holds an explicit
// EXECUTE grant on it (0022) to evaluate the tenant policies; 0082 revoked only
// its PUBLIC grant.
func TestRoleSplitAggregatorHasNoCrossTenantExecute(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	sigs := []string{
		"sbci_lease_next_job(text, timestamptz, text[], int)",
		"sbci_introspect_token(text)",
		"sbci_introspect_browser_session(text)",
		"sbci_find_identity_link(text, text)",
		"sbci_sweep_expired_evidence(timestamptz)",
		"sbci_sweep_expired_pop_replay(timestamptz)",
	}
	for _, sig := range sigs {
		if funcPriv(t, pool, "sbci_aggregator", sig) {
			t.Errorf("sbci_aggregator holds EXECUTE on %s; W5 must grant cross-tenant access, not 0015", sig)
		}
	}
}

// TestRoleSplitRuntimeSmoke proves the parameterized `SET LOCAL ROLE` actually
// works end-to-end for each role: a store bound to sbci_api runs a WithSystem
// read the api needs, and one bound to sbci_worker leases (no job present ⇒ nil)
// — i.e. the SET ROLE + EXECUTE + table grants line up on the running paths, not
// only in the has_*_privilege introspection.
func TestRoleSplitRuntimeSmoke(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	ctx := context.Background()
	now := time.Now()

	apiStore, err := store.NewForRole(pool, store.RoleAPI)
	if err != nil {
		t.Fatalf("NewForRole(api): %v", err)
	}
	if apiStore.Role() != store.RoleAPI {
		t.Fatalf("apiStore.Role() = %q, want sbci_api", apiStore.Role())
	}
	// A control-plane read the api performs at every submit (WithSystem →
	// route_registry SELECT). Succeeds only if `SET LOCAL ROLE sbci_api` +
	// sbci_current_account EXECUTE + route_registry SELECT all hold.
	if _, err := apiStore.GlobalKillSwitchActive(ctx); err != nil {
		t.Fatalf("api GlobalKillSwitchActive under sbci_api: %v", err)
	}
	if _, err := apiStore.ResolveRoute(ctx, store.FeatureSessionEnrichment); err != nil {
		t.Fatalf("api ResolveRoute under sbci_api: %v", err)
	}

	workerStore, err := store.NewForRole(pool, store.RoleWorker)
	if err != nil {
		t.Fatalf("NewForRole(worker): %v", err)
	}
	if workerStore.Role() != store.RoleWorker {
		t.Fatalf("workerStore.Role() = %q, want sbci_worker", workerStore.Role())
	}
	// Lease under sbci_worker: no job is queued, so this returns (nil, nil) — but
	// it exercises `SET LOCAL ROLE sbci_worker` + EXECUTE sbci_lease_next_job.
	lj, err := workerStore.LeaseNextJob(ctx, "smoke-worker", []string{store.FeatureSessionEnrichment}, time.Minute, now)
	if err != nil {
		t.Fatalf("worker LeaseNextJob under sbci_worker: %v", err)
	}
	if lj != nil {
		t.Fatalf("worker LeaseNextJob returned a job on an empty queue: %+v", lj)
	}

	// NewForRole rejects an invalid role loudly.
	if _, err := store.NewForRole(pool, store.Role("sbci_bogus")); err == nil {
		t.Fatal("NewForRole accepted an invalid role; it must fail loudly")
	}
}

// TestRoleSplitWorkerCanSweepExpiredEvidence pins CLOUD-01 (findings
// 2026-11-22): the worker process runs the expired-evidence sweep
// (jobs.StartEvidenceSweeper), and the worker binds sbci_worker. Before
// migration 0151 only sbci_app held EXECUTE on sbci_sweep_expired_evidence
// (0005), so in the role-split deployment the sweep failed with "permission
// denied for function" and evidence outlived its one-hour TTL whenever its job
// never reached a terminal state. The test drives the real call path: a
// worker-bound store sweeps an expired, still-queued job's evidence, and a
// fresh object is left alone (the sweep deletes by expires_at only).
func TestRoleSplitWorkerCanSweepExpiredEvidence(t *testing.T) {
	appStore, pool := newStore(t)
	ctx := context.Background()
	acct := makeAccount(t, appStore)

	now := time.Now()
	// Created two hours ago, so expires_at (created_at + 1h) is an hour past.
	expired := submitEvid(t, appStore, acct, "rs-expired", []byte(`{"secret":"old"}`), now.Add(-2*time.Hour))
	fresh := submitEvid(t, appStore, acct, "rs-fresh", []byte(`{"secret":"new"}`), now)
	if got := blobCount(t, appStore, acct); got != 2 {
		t.Fatalf("precondition: want 2 evidence blobs, got %d", got)
	}

	workerStore, err := store.NewForRole(pool, store.RoleWorker)
	if err != nil {
		t.Fatalf("NewForRole(worker): %v", err)
	}
	n, err := workerStore.SweepExpiredEvidence(ctx, now)
	if err != nil {
		t.Fatalf("SweepExpiredEvidence under sbci_worker: %v", err)
	}
	if n != 1 {
		t.Fatalf("SweepExpiredEvidence deleted %d blobs, want 1 (the expired one only)", n)
	}

	type evidenceState struct {
		deleted  bool
		hasBlob  bool
		jobState string
	}
	read := func(jobID string) evidenceState {
		t.Helper()
		var st evidenceState
		if err := pool.QueryRow(ctx,
			`SELECT eo.deleted_at IS NOT NULL,
			        EXISTS (SELECT 1 FROM evidence_blobs b
			                 WHERE b.account_id = eo.account_id AND b.blob_ref = eo.blob_ref),
			        j.state
			   FROM analysis_jobs j
			   JOIN evidence_objects eo ON eo.account_id = j.account_id AND eo.id = j.evidence_pk
			  WHERE j.account_id = $1::uuid AND j.id = $2::uuid`, acct, jobID).
			Scan(&st.deleted, &st.hasBlob, &st.jobState); err != nil {
			t.Fatalf("read evidence state of job %s: %v", jobID, err)
		}
		return st
	}
	if st := read(expired.JobID); !st.deleted || st.hasBlob || st.jobState != "queued" {
		t.Fatalf("expired evidence after the worker sweep = %+v, want deleted, no blob, job still queued", st)
	}
	if st := read(fresh.JobID); st.deleted || !st.hasBlob {
		t.Fatalf("fresh evidence after the worker sweep = %+v, want untouched", st)
	}
	if !funcPriv(t, pool, "sbci_worker", "sbci_sweep_expired_evidence(timestamptz)") {
		t.Error("sbci_worker MISSING EXECUTE on sbci_sweep_expired_evidence (0151)")
	}
	if funcPriv(t, pool, "sbci_api", "sbci_sweep_expired_evidence(timestamptz)") {
		t.Error("sbci_api holds EXECUTE on sbci_sweep_expired_evidence; the sweep is a worker-plane job (0151 grants the worker only)")
	}
}
