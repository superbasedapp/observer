package store_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/tenantctx"
	"github.com/marmutapp/superbased-observer/internal/tenantctx/attacktest"
)

// Row-level security on the telemetry lane (cloud fork-track step F005, the
// v1.49.1 fork-merge lead ruling B7): the six telemetry tables are scoped by a
// signed install context (tenantctx KindTelemetryInstall, checked by
// sbci_current_telemetry_install()), the account tables' mechanism under a
// kind of its own. F006 adds the link and view-token tables under the same
// install context, and two more signed contexts (KindTelemetryView,
// KindTelemetryLink) for the reads a view token and a link group open.

// telemetryTables are the six tables F001 creates and F005 scopes.
var telemetryTables = []string{
	"telemetry_installs", "telemetry_tokens", "telemetry_pop_replay",
	"telemetry_batches", "telemetry_events", "telemetry_quarantine",
}

// TestTelemetryInstallIsolation: under one install's context the lane sees
// and writes only that install's rows; a system transaction and an account
// transaction see none of them.
func TestTelemetryInstallIsolation(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pubA, _, _ := ed25519.GenerateKey(nil)
	pubB, _, _ := ed25519.GenerateKey(nil)
	a := telemetryExchange(t, s, pubA, now)
	b := telemetryExchange(t, s, pubB, now)
	for i, ex := range []store.TelemetryExchangeResult{a, b} {
		batch := fmt.Sprintf("0b5c3d1e-1111-4222-8333-44445555%04d", 7100+i)
		if _, err := s.IngestTelemetry(ctx, ex.InstallID, goldenEnvelope(t, ex.InstallID, batch, 1), now); err != nil {
			t.Fatalf("ingest %s: %v", ex.InstallID, err)
		}
		if err := s.QuarantineTelemetry(ctx, ex.InstallID, "bad_schema", 7); err != nil {
			t.Fatalf("quarantine %s: %v", ex.InstallID, err)
		}
		if replay, err := s.RecordTelemetryJTI(ctx, ex.InstallID, "jti-isolation", now.Add(time.Minute), now); err != nil || replay {
			t.Fatalf("record jti %s: replay %v, %v", ex.InstallID, replay, err)
		}
	}

	owners := func(tx pgx.Tx, table string) []string {
		t.Helper()
		var ids string
		if err := tx.QueryRow(ctx, fmt.Sprintf(
			`SELECT coalesce(string_agg(DISTINCT install_id, ',' ORDER BY install_id), '') FROM %s`, table)).Scan(&ids); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		if ids == "" {
			return nil
		}
		return strings.Split(ids, ",")
	}
	if err := s.WithTelemetryInstall(ctx, a.InstallID, func(ctx context.Context, tx pgx.Tx) error {
		for _, table := range telemetryTables {
			if got := owners(tx, table); len(got) != 1 || got[0] != a.InstallID {
				t.Errorf("%s under %s's context shows %v, want only %s", table, a.InstallID, got, a.InstallID)
			}
		}
		// Writing a row for the other install is refused by the policy.
		_, err := tx.Exec(ctx, `SAVEPOINT x`)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO telemetry_quarantine (install_id, reason, body_bytes) VALUES ($1, 'x', 1)`, b.InstallID); sqlState(err) != "42501" {
			t.Errorf("insert for another install under %s's context: %v, want a row-level security refusal", a.InstallID, err)
		}
		_, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT x`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for _, table := range telemetryTables {
			if got := owners(tx, table); len(got) != 0 {
				t.Errorf("%s in a system transaction shows %v, want nothing", table, got)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithAccount(ctx, kitAccountA, func(ctx context.Context, tx pgx.Tx) error {
		for _, table := range telemetryTables {
			if got := owners(tx, table); len(got) != 0 {
				t.Errorf("%s in an account transaction shows %v, want nothing", table, got)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A batch uuid another install holds is still refused as foreign, though
	// the row is now invisible to the caller.
	if _, err := s.IngestTelemetry(ctx, b.InstallID, goldenEnvelope(t, b.InstallID, "0b5c3d1e-1111-4222-8333-444455557100", 50), now); !errors.Is(err, store.ErrTelemetryBatchForeign) {
		t.Fatalf("ingest of %s's batch uuid by %s = %v, want ErrTelemetryBatchForeign", a.InstallID, b.InstallID, err)
	}
}

// telemetryLinkTables are the three tables F006 creates and scopes.
var telemetryLinkTables = []string{"telemetry_link_groups", "telemetry_link_members", "telemetry_view_tokens"}

// The policy texts, as pg_get_expr prints them.
const (
	polInstall = "(install_id = sbci_current_telemetry_install())"
	polView    = "(install_id IN ( SELECT s.install_id\n   FROM telemetry_view_scope(sbci_current_telemetry_view(), now()) s(install_id)))"
	polLink    = "(install_id IN ( SELECT m.install_id\n   FROM telemetry_link_members m\n  WHERE (m.group_id = sbci_current_telemetry_link())))"
	polGroup   = "(group_id = sbci_current_telemetry_link())"
)

// TestTelemetryTablesAreScopedLikeTenantTables pins the shape F005 and F006
// give the lane: each table has row-level security enabled and forced and
// exactly the policies below (F005's one install policy, F006's view-token,
// link-group and staff reads); the worker, the aggregator and PUBLIC hold
// nothing on any of them; the lane's roles hold exactly the verbs the store
// uses.
func TestTelemetryTablesAreScopedLikeTenantTables(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	ctx := context.Background()
	want := map[string][]string{
		"telemetry_installs":     {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_tokens":       {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_pop_replay":   {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_batches":      {"DELETE", "INSERT", "SELECT"},
		"telemetry_events":       {"DELETE", "INSERT", "SELECT"},
		"telemetry_quarantine":   {"DELETE", "INSERT", "SELECT"},
		"telemetry_link_groups":  {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_link_members": {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_view_tokens":  {"DELETE", "INSERT", "SELECT", "UPDATE"},
	}
	// policy name -> "command|roles|USING|WITH CHECK" (command: * all, r select,
	// a insert, w update, d delete).
	install := func(table string) map[string]string {
		return map[string]string{table + "_install": "*|public|" + polInstall + "|" + polInstall}
	}
	reads := func(table string) map[string]string {
		m := install(table)
		m[table+"_view"] = "r|sbci_api,sbci_app|" + polView + "|"
		m[table+"_link"] = "r|sbci_api,sbci_app|" + polLink + "|"
		m[table+"_staff"] = "r|sbci_staff|true|"
		return m
	}
	wantPolicies := map[string]map[string]string{
		"telemetry_installs":   reads("telemetry_installs"),
		"telemetry_tokens":     install("telemetry_tokens"),
		"telemetry_pop_replay": install("telemetry_pop_replay"),
		"telemetry_batches":    reads("telemetry_batches"),
		"telemetry_events": func() map[string]string {
			// Staff never reads a deep-disclosure event (review S2).
			m := reads("telemetry_events")
			m["telemetry_events_staff"] = "r|sbci_staff|(NOT deep_only)|"
			return m
		}(),
		"telemetry_quarantine": func() map[string]string {
			m := install("telemetry_quarantine")
			m["telemetry_quarantine_staff"] = "r|sbci_staff|true|"
			return m
		}(),
		"telemetry_link_groups": {
			"telemetry_link_groups_link":  "*|sbci_api,sbci_app|" + polGroup + "|" + polGroup,
			"telemetry_link_groups_staff": "r|sbci_staff|true|",
		},
		"telemetry_link_members": func() map[string]string {
			// The install reads and leaves its own membership; it writes one
			// only into the group of the link context too (review S6).
			joinCheck := "((install_id = sbci_current_telemetry_install()) AND (group_id = sbci_current_telemetry_link()))"
			m := map[string]string{
				"telemetry_link_members_install_read":  "r|sbci_api,sbci_app|" + polInstall + "|",
				"telemetry_link_members_install_leave": "d|sbci_api,sbci_app|" + polInstall + "|",
				"telemetry_link_members_install_join":  "a|sbci_api,sbci_app||" + joinCheck,
				"telemetry_link_members_install_move":  "w|sbci_api,sbci_app|" + polInstall + "|" + joinCheck,
			}
			m["telemetry_link_members_link_read"] = "r|sbci_api,sbci_app|" + polGroup + "|"
			m["telemetry_link_members_link_remove"] = "d|sbci_api,sbci_app|" + polGroup + "|"
			m["telemetry_link_members_staff"] = "r|sbci_staff|true|"
			return m
		}(),
		"telemetry_view_tokens": install("telemetry_view_tokens"),
	}
	for _, table := range append(append([]string{}, telemetryTables...), telemetryLinkTables...) {
		var enabled, forced bool
		if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = $1::regclass`, table).Scan(&enabled, &forced); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if !enabled || !forced {
			t.Errorf("%s: rls %v forced %v", table, enabled, forced)
		}
		rows, err := pool.Query(ctx, `
			SELECT p.polname, p.polcmd::text,
			       array_to_string(ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END
			                               FROM unnest(p.polroles) r ORDER BY 1), ','),
			       coalesce(pg_get_expr(p.polqual, p.polrelid), ''), coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
			  FROM pg_policy p WHERE p.polrelid = $1::regclass`, table)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		got := map[string]string{}
		for rows.Next() {
			var name, cmd, roles, qual, check string
			if err := rows.Scan(&name, &cmd, &roles, &qual, &check); err != nil {
				t.Fatal(err)
			}
			got[name] = cmd + "|" + roles + "|" + qual + "|" + check
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(got) != fmt.Sprint(wantPolicies[table]) {
			t.Errorf("%s policies:\n got %v\nwant %v", table, got, wantPolicies[table])
		}
		for _, role := range []string{"sbci_api", "sbci_app"} {
			var got []string
			if err := pool.QueryRow(ctx, `
				SELECT coalesce(array_agg(p ORDER BY p), '{}') FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p
				 WHERE has_table_privilege($1, $2, p)`, role, table).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if strings.Join(got, ",") != strings.Join(want[table], ",") {
				t.Errorf("%s holds %v on %s, want %v", role, got, table, want[table])
			}
		}
		for _, role := range []string{"sbci_worker", "sbci_aggregator", "public"} {
			var held bool
			if err := pool.QueryRow(ctx, `
				SELECT bool_or(has_table_privilege($1, $2, p)) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) p`, role, table).Scan(&held); err != nil {
				t.Fatal(err)
			}
			if held {
				t.Errorf("%s holds a privilege on %s", role, table)
			}
		}
	}
	// Each context check is a definer owned by sbci_defs with a pinned
	// search path, and is the only function that reads its setting (the
	// account rule of TestTenantContextKeyPosture, for each telemetry kind).
	for fn, setting := range map[string]string{
		"sbci_current_telemetry_install": "sbci.telemetry_install",
		"sbci_current_telemetry_view":    "sbci.telemetry_view",
		"sbci_current_telemetry_link":    "sbci.telemetry_link",
	} {
		var owner string
		var secDef bool
		var config []string
		if err := pool.QueryRow(ctx, `SELECT pg_get_userbyid(proowner), prosecdef, proconfig FROM pg_proc WHERE oid = ($1 || '()')::regprocedure`, fn).Scan(&owner, &secDef, &config); err != nil {
			t.Fatalf("%s: %v", fn, err)
		}
		if owner != "sbci_defs" || !secDef || len(config) != 1 || config[0] != "search_path=pg_catalog, pg_temp" {
			t.Fatalf("%s(): owner %q definer %v config %v", fn, owner, secDef, config)
		}
		var readers []string
		if err := pool.QueryRow(ctx, `
			SELECT coalesce(array_agg(p.oid::regprocedure::text), '{}') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
			 WHERE n.nspname = 'public' AND p.prosrc LIKE '%' || $1 || '%' AND p.proname <> $2`, setting, fn).Scan(&readers); err != nil {
			t.Fatal(err)
		}
		if len(readers) != 0 {
			t.Fatalf("these read %s directly instead of %s(): %v", setting, fn, readers)
		}
	}
}

// TestTelemetrySweepWindowsMatchTheDefiner pins the sweep definer's windows
// to the store's retention constants, so the Go names and the SQL that acts
// on them cannot drift apart.
func TestTelemetrySweepWindowsMatchTheDefiner(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	var src string
	if err := pool.QueryRow(context.Background(), `SELECT prosrc FROM pg_proc WHERE oid = 'sbci_sweep_telemetry(timestamptz)'::regprocedure`).Scan(&src); err != nil {
		t.Fatal(err)
	}
	days := func(d time.Duration) string { return fmt.Sprintf("interval '%d days'", int(d/(24*time.Hour))) }
	for name, want := range map[string]string{
		"TelemetryEventRetention":      "received_at < v_now - " + days(store.TelemetryEventRetention),
		"TelemetryDeepRetention":       "deep_only AND received_at < v_now - " + days(store.TelemetryDeepRetention),
		"TelemetryQuarantineRetention": "telemetry_quarantine WHERE received_at < v_now - " + days(store.TelemetryQuarantineRetention),
		"TelemetryIdleInstallTTL":      "i.created_at < v_now - " + days(store.TelemetryIdleInstallTTL),
		"batches (deep window)":        "b.received_at < v_now - " + days(store.TelemetryDeepRetention),
	} {
		if !strings.Contains(src, want) {
			t.Errorf("%s: the sweep definer has no %q", name, want)
		}
	}
	if !strings.Contains(src, "LEAST(p_now, clock_timestamp())") {
		t.Error("the sweep definer no longer bounds p_now by the database's clock")
	}
}

// TestTelemetryInstallContextAttackKit runs the shared attack-test kit
// against sbci_current_telemetry_install() as a runtime login in sbci_app:
// forged, expired and wrong-scope (account-kind) tokens, reuse across
// transactions, a raw set_config of a bare install id, RESET and DISCARD
// ALL, and a missing context all see and write nothing; a valid context sees
// exactly its own install.
func TestTelemetryInstallContextAttackKit(t *testing.T) {
	t.Parallel()
	f := newKitFixture(t)
	ctx := t.Context()
	for _, stmt := range []string{
		`CREATE TABLE telemetryctx_probe (
			install_id text NOT NULL DEFAULT sbci_current_telemetry_install(),
			body       text NOT NULL DEFAULT '')`,
		`ALTER TABLE telemetryctx_probe ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE telemetryctx_probe FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY telemetryctx_probe_install ON telemetryctx_probe
			USING (install_id = sbci_current_telemetry_install()) WITH CHECK (install_id = sbci_current_telemetry_install())`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON telemetryctx_probe TO sbci_app`,
		`INSERT INTO telemetryctx_probe (install_id, body) VALUES ('` + kitInstallA + `', 'a'), ('` + kitInstallB + `', 'b')`,
	} {
		if _, err := f.admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("fixture: %v\n%s", err, stmt)
		}
	}
	attacktest.Run(t, attacktest.Harness{
		Kind:  tenantctx.KindTelemetryInstall,
		Key:   kitKey(),
		A:     kitInstallA,
		B:     kitInstallB,
		Begin: []string{"BEGIN", "SET LOCAL ROLE sbci_app"},
		Open: func(ctx context.Context) (attacktest.Session, error) {
			conn, err := pgx.ConnectConfig(ctx, f.login)
			if err != nil {
				return nil, err
			}
			return &telemetryKitSession{conn: conn}, nil
		},
	})
}

const (
	kitInstallA = "inst-0123456789ab"
	kitInstallB = "inst-ba9876543210"
)

// telemetryKitSession is one runtime-login connection over the install probe.
type telemetryKitSession struct{ conn *pgx.Conn }

func (s *telemetryKitSession) Exec(ctx context.Context, query string, args ...any) error {
	_, err := s.conn.Exec(ctx, query, args...)
	return err
}

func (s *telemetryKitSession) Visible(ctx context.Context) ([]string, error) {
	var ids string
	if err := s.conn.QueryRow(ctx,
		`SELECT coalesce(string_agg(DISTINCT install_id, ',' ORDER BY install_id), '') FROM telemetryctx_probe`).Scan(&ids); err != nil {
		return nil, err
	}
	if ids == "" {
		return nil, nil
	}
	return strings.Split(ids, ","), nil
}

func (s *telemetryKitSession) Current(ctx context.Context) (string, error) {
	var id string
	err := s.conn.QueryRow(ctx, `SELECT coalesce(sbci_current_telemetry_install(), '')`).Scan(&id)
	return id, err
}

func (s *telemetryKitSession) Insert(ctx context.Context, installID string) error {
	_, err := s.conn.Exec(ctx, `INSERT INTO telemetryctx_probe (install_id, body) VALUES ($1, 'attacktest')`, installID)
	return err
}

func (s *telemetryKitSession) Close() error { return s.conn.Close(context.Background()) }
