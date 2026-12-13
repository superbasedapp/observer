package db

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/migplan"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
	"github.com/marmutapp/superbased-observer/internal/migplan/sqliteledger/ledgertest"
)

// plannerTables stages the tables every observer_planner store holds: the
// Daily Briefing's snapshots, the probe, and the telemetry rail the planner
// shares with this build (its F008/F009, this build's F001/F002).
func plannerTables(t *testing.T, ctx context.Context, d *sql.DB) {
	t.Helper()
	exec := func(q string) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	exec(`CREATE TABLE briefing_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL UNIQUE, json TEXT NOT NULL, generated_at TEXT NOT NULL)`)
	exec(`CREATE TABLE analysis_calls (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL)`)
	exists, err := columnPresent(ctx, d, forkProbeTable, "dedup_key")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		return
	}
	for _, name := range forkRailFiles {
		body, err := fs.ReadFile(forkmigrations.Files, name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
	}
}

// setRecords writes schema_meta records.
func setRecords(t *testing.T, ctx context.Context, d *sql.DB, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		if _, err := d.ExecContext(ctx,
			`INSERT INTO schema_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v,
		); err != nil {
			t.Fatalf("record %s: %v", k, err)
		}
	}
}

// stepRecords returns applied records for upstream steps from..to.
func stepRecords(from, to int) map[string]string {
	out := map[string]string{}
	for v := from; v <= to; v++ {
		out[migplan.StepKey(v)] = migplan.RecordApplied
	}
	return out
}

// plannerTrackRecords returns the planner track's F001-F009 records.
func plannerTrackRecords() map[string]string {
	out := map[string]string{}
	for n := 1; n <= 9; n++ {
		out[forktrack.Key(n)] = forktrack.RecordApplied
	}
	return out
}

// plannerStore is one shape of store an observer_planner build left.
type plannerStore struct {
	name  string
	shape string // a phrase the refusal must name
	stage func(t *testing.T, ctx context.Context, d *sql.DB)
}

// plannerStores are the shapes observer_planner builds left, each staged on
// the upstream lineage the planner build shared with this one.
func plannerStores() []plannerStore {
	return []plannerStore{
		{
			// Builds since 2026-11-29: upstream's steps, then the planner's
			// own track F001-F009 under this build's keys. At this build's
			// head nothing is pending, so the plan reads as complete.
			name:  "planner track at head",
			shape: "records fork_migration:1, a key",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, upstreamLineage(t), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, plannerTrackRecords())
			},
		},
		{
			name:  "planner track behind",
			shape: "records fork_migration:1, a key",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, lineageThrough(t, 261), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, plannerTrackRecords())
			},
		},
		{
			// Builds of 2026-11-25 to 2026-11-29: the planner's steps as
			// 262-270. Without the refusal this build's transition would move
			// 262/263 (the planner's briefing and analysis steps) to its own
			// telemetry steps and leave 264-270 recorded.
			name:  "pre-track 262-270",
			shape: "no fork-track record",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, lineageThrough(t, 261), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, stepRecords(262, 270))
				setRecords(t, ctx, d, map[string]string{"version": "270"})
			},
		},
		{
			// Builds of 2026-11-11 to 2026-11-25, ledgered, steps as 249-257.
			name:  "ledgered 249-257",
			shape: "no fork-track record",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, lineageThrough(t, 248), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, stepRecords(249, 257))
				setRecords(t, ctx, d, map[string]string{"version": "257"})
			},
		},
		{
			// Builds of 2026-10-17 to 2026-11-01, pre-ledger, steps as
			// 164-170: only the version record.
			name:  "pre-ledger 164-170",
			shape: "no fork-track record",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, lineageThrough(t, 163), lateSteps); err != nil {
					t.Fatal(err)
				}
				ledgertest.StripLedger(t, d)
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, map[string]string{"version": "170"})
			},
		},
		{
			// A store this build's v1.49.1 already moved: the planner's
			// 262/263 became fork_migration:1/2 and 264-270 stayed.
			name:  "pre-track moved by v1.49.1",
			shape: "records fork_migration:1, a key",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, upstreamLineage(t), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, stepRecords(264, 270))
				setRecords(t, ctx, d, map[string]string{
					forktrack.Key(1):        forktrack.RecordApplied,
					forktrack.Key(2):        forktrack.RecordApplied,
					forktrack.TransitionKey: "262->1,263->2",
				})
			},
		},
		{
			name:  "transition marker only",
			shape: "cannot attribute",
			stage: func(t *testing.T, ctx context.Context, d *sql.DB) {
				if err := nodeRunner(ctx, d, upstreamLineage(t), lateSteps); err != nil {
					t.Fatal(err)
				}
				plannerTables(t, ctx, d)
				setRecords(t, ctx, d, map[string]string{forktrack.TransitionKey: "262->1,263->2"})
			},
		},
	}
}

// TestPlannerForkStoreIsRefused pins PLN-5: a store an observer_planner
// build wrote is refused loudly, before anything runs, and is left exactly as
// it was: its schema and every schema_meta record. Both the runner (whose
// lock-free fast path would otherwise return on a plan the planner's records
// make read as complete) and reconcileForkLineage refuse it.
func TestPlannerForkStoreIsRefused(t *testing.T) {
	for _, tc := range plannerStores() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			d := ledgertest.OpenRaw(t)
			tc.stage(t, ctx, d)
			meta := ledgertest.Meta(t, d)
			schema := schemaOf(t, d)

			err := runMigrations(ctx, d)
			if !errors.Is(err, errPlannerForkStore) {
				t.Fatalf("runMigrations = %v, want the planner refusal", err)
			}
			for _, want := range []string{
				plannerProbeTable, plannerRemapKey, tc.shape, "nothing was changed",
				"Keep using the observer_planner build", "stop every observer_planner process",
				"move the database file aside together with its -wal and -shm files (it keeps its data)",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not name %q", err, want)
				}
			}
			// The remedy is what can be done today (lead ruling, round 3): no
			// planner build that remaps its steps exists yet.
			if strings.Contains(err.Error(), "renumbered") || strings.Contains(err.Error(), "upgrade it") {
				t.Errorf("refusal %q offers a planner build that does not exist", err)
			}

			conn, err := d.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := reconcileForkLineage(ctx, conn); !errors.Is(err, errPlannerForkStore) {
				t.Errorf("reconcileForkLineage = %v, want the planner refusal", err)
			}
			_ = conn.Close()

			if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
				t.Errorf("the refusal changed schema_meta:\nbefore %v\nafter  %v", meta, after)
			}
			if after := schemaOf(t, d); after != schema {
				t.Errorf("the refusal changed the schema")
			}
		})
	}
}

// TestOpenNamesThePlannerStoreFile: the refusal asks the user to move the
// database file aside, so db.Open (the daemon, the CLI and every hook process)
// names the file it refused, and still changes nothing.
func TestOpenNamesThePlannerStoreFile(t *testing.T) {
	ctx := context.Background()
	d := ledgertest.OpenRaw(t)
	plannerStores()[0].stage(t, ctx, d)
	var path string
	if err := d.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil || path == "" {
		t.Fatalf("database path: %q %v", path, err)
	}
	meta := ledgertest.Meta(t, d)
	_ = d.Close()

	database, err := Open(ctx, Options{Path: path})
	if err == nil {
		_ = database.Close()
		t.Fatal("db.Open opened a planner store")
	}
	if !errors.Is(err, errPlannerForkStore) || !strings.Contains(err.Error(), path) {
		t.Errorf("db.Open = %v, want the planner refusal naming %s", err, path)
	}
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if after := ledgertest.Meta(t, raw); !mapsEqual(meta, after) {
		t.Errorf("db.Open changed schema_meta:\nbefore %v\nafter  %v", meta, after)
	}
}

// TestPlannerTrackStoreAtHeadPlansNothing pins why the runner checks before
// its fast path: on a planner-track store at this build's head the plan is
// a no-op and the fork track reads as applied, so a check that ran only
// inside the migration transaction would never run.
func TestPlannerTrackStoreAtHeadPlansNothing(t *testing.T) {
	ctx := context.Background()
	d := ledgertest.OpenRaw(t)
	plannerStores()[0].stage(t, ctx, d)
	if plan, err := PlanMigrations(ctx, d); err != nil || !plan.Noop() {
		t.Fatalf("plan = %+v (%v), want a no-op: the fixture no longer shows the fast-path case", plan, err)
	}
	if forkTrackPending(ctx, d, forkmigrations.Files) {
		t.Fatal("the fork track reads as pending: the fixture no longer shows the fast-path case")
	}
}

// TestPlannerRemappedStoreIsNotRefused pins plannerRemapKey: a planner store
// whose planner build moved its steps off this build's keys and recorded the
// marker migrates normally, and so does every store without the probe table.
func TestPlannerRemappedStoreIsNotRefused(t *testing.T) {
	ctx := context.Background()
	d := ledgertest.OpenRaw(t)
	if err := nodeRunner(ctx, d, lineageThrough(t, 261), lateSteps); err != nil {
		t.Fatal(err)
	}
	plannerTables(t, ctx, d)
	setRecords(t, ctx, d, map[string]string{
		forktrack.Key(1): forktrack.RecordApplied,
		forktrack.Key(2): forktrack.RecordApplied,
		plannerRemapKey:  "planner steps at F101-F107",
	})
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("runMigrations on a remapped planner store: %v", err)
	}
	entries, err := readMigrationEntries()
	if err != nil {
		t.Fatal(err)
	}
	if v, err := currentVersion(ctx, d); err != nil || v != entries[len(entries)-1].version {
		t.Errorf("version = %d (%v), want %d", v, err, entries[len(entries)-1].version)
	}

	fresh := ledgertest.OpenRaw(t)
	if err := runMigrations(ctx, fresh); err != nil {
		t.Fatalf("runMigrations on a fresh store: %v", err)
	}
	if err := refusePlannerFork(ctx, fresh); err != nil {
		t.Errorf("refusePlannerFork on a store this build created: %v", err)
	}
}

// TestPlannerShapesNameEveryStore pins the shape table: the two shapes the
// planner's builds leave are named, and its last row matches every store, so
// a planner store without the marker is never let through.
func TestPlannerShapesNameEveryStore(t *testing.T) {
	for i, tc := range []struct {
		r    plannerRecords
		want int
	}{
		{plannerRecords{trackStep1: true, track: true}, 0},
		{plannerRecords{}, 1},
		{plannerRecords{track: true}, 2},
	} {
		got := -1
		for j, s := range plannerShapes {
			if s.matches(tc.r) {
				got = j
				break
			}
		}
		if got != tc.want {
			t.Errorf("case %d: %+v matched row %d, want %d", i, tc.r, got, tc.want)
		}
	}
}

// TestPlannerProbeTableIsForkOnly pins the probe: no step of this build
// creates or names briefing_snapshots. A step that did would make every store
// read as a planner store, so taking the planner's table into this lineage
// (PLANNER review section 6, item 4) must change plannerProbeTable first.
func TestPlannerProbeTableIsForkOnly(t *testing.T) {
	for name, files := range map[string]fs.FS{"migrations": migrations.Files, "forkmigrations": forkmigrations.Files} {
		err := fs.WalkDir(files, ".", func(path string, de fs.DirEntry, err error) error {
			if err != nil || de.IsDir() {
				return err
			}
			body, err := fs.ReadFile(files, path)
			if err != nil {
				return err
			}
			if strings.Contains(string(body), plannerProbeTable) {
				t.Errorf("%s/%s names %s: refusePlannerFork would refuse this build's own stores", name, path, plannerProbeTable)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasPrefix(plannerRemapKey, strings.TrimSuffix(forktrack.LikePattern, "%")) {
		t.Errorf("plannerRemapKey %q is not selected by forktrack.LikePattern %q", plannerRemapKey, forktrack.LikePattern)
	}
	if _, ok := forktrack.ParseKey(plannerRemapKey); ok || plannerRemapKey == forktrack.TransitionKey {
		t.Errorf("plannerRemapKey %q reads as a fork-track record", plannerRemapKey)
	}
}
