package db

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/marmutapp/superbased-observer/internal/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/migplan"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
	"github.com/marmutapp/superbased-observer/internal/migplan/sqliteledger/ledgertest"
)

// TestForkLineageStoreReconciles builds a store the way each pre-ledger
// private-fork generation left it (upstream migrations through the
// generation's base, then the fork's telemetry rail recorded up to its max)
// and proves the runner reaches head: upstream's same-numbered steps apply,
// the renumbered 262/263 replay without failing, and staged telemetry rows
// survive. TestLedgeredForkStoreReconciles covers the ledgered generation.
func TestForkLineageStoreReconciles(t *testing.T) {
	for _, g := range forkGenerations {
		if g.marker != 0 {
			continue
		}
		t.Run(strconv.Itoa(g.base+1)+"-"+strconv.Itoa(g.max), func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "fork.db")
			dsn := "file:" + path + "?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_txlock=immediate"
			database, err := sql.Open("sqlite", dsn)
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			defer database.Close()
			entries, err := readMigrationEntries()
			if err != nil {
				t.Fatalf("readMigrationEntries: %v", err)
			}
			exec := func(sqlText string) {
				t.Helper()
				if _, err := database.ExecContext(ctx, sqlText); err != nil {
					t.Fatalf("exec: %v", err)
				}
			}
			exec(`CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
			var latest int
			for _, e := range entries {
				latest = e.version
				if e.version > g.base {
					continue
				}
				body, err := fs.ReadFile(migrations.Files, e.filename)
				if err != nil {
					t.Fatal(err)
				}
				exec(string(body))
			}
			// The old fork build applied its telemetry rail under (base, max].
			for _, name := range forkRailFiles {
				body, err := fs.ReadFile(forkmigrations.Files, name)
				if err != nil {
					t.Fatal(err)
				}
				exec(string(body))
			}
			exec(`INSERT INTO telemetry_staged (install_id, seq, event, payload, created_at, dedup_key) VALUES ('inst-a', 1, 'token_use', '{}', '2026-10-01T00:00:00Z', 'k1')`)
			exec(`INSERT INTO schema_meta(key, value) VALUES ('version', '` + strconv.Itoa(g.max) + `') ON CONFLICT(key) DO UPDATE SET value = excluded.value`)

			if err := runMigrations(ctx, database); err != nil {
				t.Fatalf("runMigrations on a fork-lineage store: %v", err)
			}
			v, err := currentVersion(ctx, database)
			if err != nil || v != latest {
				t.Fatalf("version = %d (%v), want %d", v, err, latest)
			}
			for _, table := range []string{"org_display_policy", "tool_installs", "plan_accounts", "project_remotes", "telemetry_staged", "telemetry_state"} {
				var n int
				if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
					t.Errorf("table %s missing after reconcile (n=%d, err=%v)", table, n, err)
				}
			}
			var n int
			if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('project_commits') WHERE name = 'patch_fp'`).Scan(&n); err != nil || n != 1 {
				t.Errorf("upstream 165's project_commits.patch_fp missing after reconcile (n=%d, err=%v)", n, err)
			}
			var staged int
			if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_staged WHERE dedup_key = 'k1'`).Scan(&staged); err != nil || staged != 1 {
				t.Errorf("staged telemetry row lost: n=%d err=%v", staged, err)
			}
			assertForkTrackApplied(t, ledgertest.Meta(t, database))
			if err := runMigrations(ctx, database); err != nil {
				t.Fatalf("second runMigrations: %v", err)
			}
		})
	}
}

// forkRailFiles are the fork track's files, which every older fork build
// ran under upstream numbers.
var forkRailFiles = []string{"F001_telemetry_staging.sql", "F002_telemetry_staged_dedup.sql"}

// assertForkTrackApplied checks that every fork-track step is recorded
// applied.
func assertForkTrackApplied(t *testing.T, meta map[string]string) {
	t.Helper()
	for n := 1; n <= len(forkRailFiles); n++ {
		if got := meta[forktrack.Key(n)]; got != forktrack.RecordApplied {
			t.Errorf("fork step %d record = %q, want %q", n, got, forktrack.RecordApplied)
		}
	}
}

// TestUpstreamStoreInForkRangeIsNotRewound pins the probe: an upstream-lineage
// store inside a fork generation's range has no telemetry_staged table and
// keeps its version record.
func TestUpstreamStoreInForkRangeIsNotRewound(t *testing.T) {
	for _, version := range []int{149, 166} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			ctx := context.Background()
			database, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "up.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if _, err := database.ExecContext(ctx, `CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(ctx, `INSERT INTO schema_meta(key, value) VALUES ('version', ?)`, strconv.Itoa(version)); err != nil {
				t.Fatal(err)
			}
			conn, err := database.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := reconcileForkLineage(ctx, conn); err != nil {
				t.Fatalf("reconcileForkLineage: %v", err)
			}
			var got string
			if err := conn.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = 'version'`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != strconv.Itoa(version) {
				t.Fatalf("version record = %s after reconcile on an upstream store, want %d", got, version)
			}
		})
	}
}

// ledgeredForkLineage is what a private-fork build of 2026-11-01 to
// 2026-11-11 embedded: the shared lineage through 211, then the fork's
// telemetry rail as 212/213 (the files that are now fork-track F001/F002).
func ledgeredForkLineage(t *testing.T) fstest.MapFS {
	t.Helper()
	out := lineageThrough(t, 211)
	for old, cur := range map[string]string{
		"212_telemetry_staging.sql":      "F001_telemetry_staging.sql",
		"213_telemetry_staged_dedup.sql": "F002_telemetry_staged_dedup.sql",
	} {
		b, err := fs.ReadFile(forkmigrations.Files, cur)
		if err != nil {
			t.Fatalf("read %s: %v", cur, err)
		}
		out[old] = &fstest.MapFile{Data: b}
	}
	return out
}

// upstreamLineage is this build's upstream lineage, which holds no fork
// step: what a plain upstream binary embeds.
func upstreamLineage(t *testing.T) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	entries, err := readMigrationEntries()
	if err != nil {
		t.Fatalf("readMigrationEntries: %v", err)
	}
	for _, e := range entries {
		b, err := fs.ReadFile(migrations.Files, e.filename)
		if err != nil {
			t.Fatalf("read %s: %v", e.filename, err)
		}
		out[e.filename] = &fstest.MapFile{Data: b}
	}
	return out
}

// TestLedgeredForkStoreReconciles stages the node store a private-fork build
// of 2026-11-01 to 2026-11-11 left (a per-step ledger whose records 212 and
// 213 are the fork's telemetry rail) and proves this build runs upstream's
// 212 (which the stale record would otherwise hide), replays the fork's rail
// as 262/263, keeps the staged rows and settles: a second run plans nothing.
//
// There is no "an upstream binary ran on it first" shape to stage: a plain
// upstream binary reads 212 as recorded, skips it, and then fails at 217,
// whose index needs a process_runs column 212 adds, so its batch rolls back
// and the store stays as the fork build left it.
func TestLedgeredForkStoreReconciles(t *testing.T) {
	ctx := context.Background()
	d := ledgertest.OpenRaw(t)
	// The old builds carried only the wave fork's late steps.
	if err := nodeRunner(ctx, d, ledgeredForkLineage(t), lateSteps[:2]); err != nil {
		t.Fatalf("old fork build: %v", err)
	}
	if v, _ := Version(ctx, d); v != 213 {
		t.Fatalf("staged version = %d, want 213", v)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO telemetry_staged (install_id, seq, event, payload, created_at, dedup_key) VALUES ('inst-a', 1, 'token_use', '{}', '2026-11-05T00:00:00Z', 'k1')`); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("runMigrations on a ledgered fork store: %v", err)
	}
	entries, err := readMigrationEntries()
	if err != nil {
		t.Fatal(err)
	}
	latest := entries[len(entries)-1].version
	if v, err := currentVersion(ctx, d); err != nil || v != latest {
		t.Fatalf("version = %d (%v), want %d", v, err, latest)
	}
	if has, err := columnPresent(ctx, d, "process_runs", "capture_class"); err != nil || !has {
		t.Errorf("upstream 212's process_runs.capture_class present=%v err=%v, want present", has, err)
	}
	for _, table := range []string{"process_rollups", "process_capture_stats", "telemetry_staged", "telemetry_state"} {
		var n int
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing after reconcile (n=%d, err=%v)", table, n, err)
		}
	}
	meta := ledgertest.Meta(t, d)
	if got := meta[migplan.StepKey(212)]; got != migplan.RecordApplied {
		t.Errorf("step 212 record = %q, want %q", got, migplan.RecordApplied)
	}
	assertForkTrackApplied(t, meta)
	if got, ok := meta[migplan.StepKey(213)]; ok {
		t.Errorf("the fork's old step 213 record survived (%q); 213 is a retired number", got)
	}
	var staged int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_staged WHERE dedup_key = 'k1'`).Scan(&staged); err != nil || staged != 1 {
		t.Errorf("staged telemetry row lost: n=%d err=%v", staged, err)
	}

	// Settled: nothing left to plan, and a second run changes nothing.
	if plan, err := PlanMigrations(ctx, d); err != nil || !plan.Noop() {
		t.Errorf("plan after reconcile = %+v (%v), want a no-op", plan, err)
	}
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("second runMigrations: %v", err)
	}
	if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
		t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
	}
}

// fork250Lineage is what a private-fork build of 2026-11-11 to 2026-11-25
// embedded: the shared lineage through 249, then the fork's telemetry rail as
// 250/251 (the files that are now fork-track F001/F002). 249 is a reservation, so the
// shared lineage stops at 248.
func fork250Lineage(t *testing.T) fstest.MapFS {
	t.Helper()
	out := lineageThrough(t, 249)
	for old, cur := range map[string]string{
		"250_telemetry_staging.sql":      "F001_telemetry_staging.sql",
		"251_telemetry_staged_dedup.sql": "F002_telemetry_staged_dedup.sql",
	} {
		b, err := fs.ReadFile(forkmigrations.Files, cur)
		if err != nil {
			t.Fatalf("read %s: %v", cur, err)
		}
		out[old] = &fstest.MapFile{Data: b}
	}
	return out
}

// TestLedgeredFork250StoreReconciles stages the node store a private-fork
// build of 2026-11-11 to 2026-11-25 left (a per-step ledger whose records 250
// and 251 are the fork's telemetry rail), once as that build left it and once
// after a plain upstream 1.43 binary also ran on it (which reads 250/251 as
// recorded, skips them and runs 252 onward), and once after a plain
// upstream 1.45+ binary ran on it (which also runs and records its own 262,
// cloud_relay_state: the planner bug of 2026-12-02 read that record as the
// fork's next numbering and re-ran 262), and proves this build runs
// upstream's 250 (sessions.authority_org_key) and 251 (local_session_holds),
// replays the fork's rail on the fork track, keeps the staged rows and
// settles.
func TestLedgeredFork250StoreReconciles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		through int // the plain upstream binary's head; 0 = none ran
	}{
		{"as the fork build left it", 0},
		{"after an upstream 1.43 binary ran on it", 261},
		{"after an upstream 1.45+ binary ran on it (its own 262)", 1 << 30},
	} {
		upstreamRan := tc.through != 0
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			d := ledgertest.OpenRaw(t)
			if err := nodeRunner(ctx, d, fork250Lineage(t), lateSteps); err != nil {
				t.Fatalf("old fork build: %v", err)
			}
			meta := ledgertest.Meta(t, d)
			if v, _ := Version(ctx, d); v != 251 || meta[migplan.StepKey(250)] != migplan.RecordApplied {
				t.Fatalf("staged version = %d, step 250 = %q; want 251, applied", v, meta[migplan.StepKey(250)])
			}
			if _, err := d.ExecContext(ctx, `INSERT INTO telemetry_staged (install_id, seq, event, payload, created_at, dedup_key) VALUES ('inst-a', 1, 'token_use', '{}', '2026-11-20T00:00:00Z', 'k1')`); err != nil {
				t.Fatalf("seed: %v", err)
			}
			if upstreamRan {
				// A plain upstream binary has no reconcile: stage it with
				// reconcile held off (plainUpstreamRun).
				plainUpstreamRun(t, d, lineageThrough(t, tc.through))
				if got := tableExists(t, d, "cloud_relay_state"); got != (tc.through > 261) {
					t.Fatalf("staging: cloud_relay_state present = %v", got)
				}
				// The stale record hid upstream's 250 from that binary.
				if has, err := columnPresent(ctx, d, "sessions", "authority_org_key"); err != nil || has {
					t.Fatalf("staging: sessions.authority_org_key present=%v err=%v, want absent", has, err)
				}
			}

			if err := runMigrations(ctx, d); err != nil {
				t.Fatalf("runMigrations on a ledgered fork store: %v", err)
			}
			entries, err := readMigrationEntries()
			if err != nil {
				t.Fatal(err)
			}
			latest := entries[len(entries)-1].version
			if v, err := currentVersion(ctx, d); err != nil || v != latest {
				t.Fatalf("version = %d (%v), want %d", v, err, latest)
			}
			if has, err := columnPresent(ctx, d, "sessions", "authority_org_key"); err != nil || !has {
				t.Errorf("upstream 250's sessions.authority_org_key present=%v err=%v, want present", has, err)
			}
			for _, table := range []string{"local_session_holds", "telemetry_staged", "telemetry_state"} {
				var n int
				if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
					t.Errorf("table %s missing after reconcile (n=%d, err=%v)", table, n, err)
				}
			}
			meta = ledgertest.Meta(t, d)
			for _, v := range []int{250, 251} {
				if got := meta[migplan.StepKey(v)]; got != migplan.RecordApplied {
					t.Errorf("step %d record = %q, want %q", v, got, migplan.RecordApplied)
				}
			}
			assertForkTrackApplied(t, meta)
			var staged int
			if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_staged WHERE dedup_key = 'k1'`).Scan(&staged); err != nil || staged != 1 {
				t.Errorf("staged telemetry row lost: n=%d err=%v", staged, err)
			}
			if plan, err := PlanMigrations(ctx, d); err != nil || !plan.Noop() {
				t.Errorf("plan after reconcile = %+v (%v), want a no-op", plan, err)
			}
			if err := runMigrations(ctx, d); err != nil {
				t.Fatalf("second runMigrations: %v", err)
			}
			if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
				t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
			}
		})
	}
}

// TestCurrentStoreIsNotRewound pins the ledgered generation's guards: a store
// this build created holds telemetry_staged and upstream's 212, and an
// upstream store that kept an orphan 213 record (an unreleased upstream build
// used that number) has no telemetry_staged. reconcileForkLineage leaves both
// alone.
func TestCurrentStoreIsNotRewound(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		stage func(t *testing.T, d *sql.DB)
	}{
		{name: "created by this build", stage: func(t *testing.T, d *sql.DB) {
			if err := runMigrations(ctx, d); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "upstream store with an orphan 213", stage: func(t *testing.T, d *sql.DB) {
			if err := nodeRunner(ctx, d, upstreamLineage(t), lateSteps); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ExecContext(ctx, `INSERT INTO schema_meta(key, value) VALUES (?, ?)`, migplan.StepKey(213), migplan.RecordApplied); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := ledgertest.OpenRaw(t)
			tc.stage(t, d)
			before := ledgertest.Meta(t, d)
			conn, err := d.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := reconcileForkLineage(ctx, conn); err != nil {
				t.Fatalf("reconcileForkLineage: %v", err)
			}
			if after := ledgertest.Meta(t, d); !mapsEqual(before, after) {
				t.Errorf("reconcile changed schema_meta:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func columnPresent(ctx context.Context, d *sql.DB, table, column string) (bool, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
