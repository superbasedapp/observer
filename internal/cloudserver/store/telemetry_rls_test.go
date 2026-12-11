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
// kind of its own.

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

// TestTelemetryTablesAreScopedLikeTenantTables pins F005's shape: each table
// has row-level security enabled and forced and exactly the one install
// policy; the worker, the aggregator and PUBLIC hold nothing on any of them;
// the lane's roles hold exactly the verbs the store uses.
func TestTelemetryTablesAreScopedLikeTenantTables(t *testing.T) {
	pool := cloudtestpg.NewDB(t)
	ctx := context.Background()
	want := map[string][]string{
		"telemetry_installs":   {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_tokens":     {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_pop_replay": {"DELETE", "INSERT", "SELECT", "UPDATE"},
		"telemetry_batches":    {"DELETE", "INSERT", "SELECT"},
		"telemetry_events":     {"DELETE", "INSERT", "SELECT"},
		"telemetry_quarantine": {"DELETE", "INSERT", "SELECT"},
	}
	for _, table := range telemetryTables {
		var enabled, forced bool
		var policies []string
		if err := pool.QueryRow(ctx, `
			SELECT c.relrowsecurity, c.relforcerowsecurity,
			       coalesce(array_agg(p.polname || '=' || pg_get_expr(p.polqual, p.polrelid) || '|' || pg_get_expr(p.polwithcheck, p.polrelid) ORDER BY p.polname) FILTER (WHERE p.polname IS NOT NULL), '{}')
			  FROM pg_class c LEFT JOIN pg_policy p ON p.polrelid = c.oid
			 WHERE c.oid = $1::regclass
			 GROUP BY 1, 2`, table).Scan(&enabled, &forced, &policies); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		check := "(install_id = sbci_current_telemetry_install())"
		if !enabled || !forced || len(policies) != 1 || policies[0] != table+"_install="+check+"|"+check {
			t.Errorf("%s: rls %v forced %v policies %v", table, enabled, forced, policies)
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
	var owner string
	var secDef bool
	var config []string
	if err := pool.QueryRow(ctx, `SELECT pg_get_userbyid(proowner), prosecdef, proconfig FROM pg_proc WHERE oid = 'sbci_current_telemetry_install()'::regprocedure`).Scan(&owner, &secDef, &config); err != nil {
		t.Fatal(err)
	}
	if owner != "sbci_defs" || !secDef || len(config) != 1 || config[0] != "search_path=pg_catalog, pg_temp" {
		t.Fatalf("sbci_current_telemetry_install(): owner %q definer %v config %v", owner, secDef, config)
	}
	// Only the check function reads the setting (the account rule of
	// TestTenantContextKeyPosture, for the install kind).
	var readers []string
	if err := pool.QueryRow(ctx, `
		SELECT coalesce(array_agg(p.oid::regprocedure::text), '{}') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		 WHERE n.nspname = 'public' AND p.prosrc LIKE '%sbci.telemetry_install%' AND p.proname <> 'sbci_current_telemetry_install'`).Scan(&readers); err != nil {
		t.Fatal(err)
	}
	if len(readers) != 0 {
		t.Fatalf("these read the install setting directly instead of sbci_current_telemetry_install(): %v", readers)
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
