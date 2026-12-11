package db

import (
	"context"
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/marmutapp/superbased-observer/internal/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/migplan"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack/sqlitetrack"
	"github.com/marmutapp/superbased-observer/internal/migplan/sqliteledger/ledgertest"
)

// preTrackLineage is what the private-fork builds of 2026-11-25 to
// 2026-11-29 embedded, the last ones before the fork-owned track: the
// upstream lineage through 261, then the fork's telemetry rail as 262/263.
// sb's live node stores were migrated by them. Upstream's own 262 (1.45,
// cloud_relay_state) came later, so the shared part stops at 261.
func preTrackLineage(t *testing.T) fstest.MapFS {
	t.Helper()
	out := lineageThrough(t, 261)
	for old, cur := range map[string]string{
		"262_telemetry_staging.sql":      "F001_telemetry_staging.sql",
		"263_telemetry_staged_dedup.sql": "F002_telemetry_staged_dedup.sql",
	} {
		b, err := fs.ReadFile(forkmigrations.Files, cur)
		if err != nil {
			t.Fatalf("read %s: %v", cur, err)
		}
		out[old] = &fstest.MapFile{Data: b}
	}
	return out
}

// laterUpstreamLineage is a synthetic later upstream release over the
// lineage through 261 that ships its own 262-264. Each step is a plain
// CREATE TABLE, so running one twice fails: a test that re-runs an upstream
// step by mistake sees it. (Upstream's real 262 is covered by the tests that
// run upstreamLineage.)
func laterUpstreamLineage(t *testing.T) fstest.MapFS {
	t.Helper()
	out := lineageThrough(t, 261)
	for _, n := range []string{"262", "263", "264"} {
		out[n+"_upstream_later.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE upstream_later_" + n + " (id INTEGER PRIMARY KEY);\n")}
	}
	return out
}

// plainUpstreamRun runs a plain upstream binary (no fork reconcile, no fork
// track) over lineage on d. This build's runner always reconciles, so the
// staging run holds reconcile off with a placeholder transition marker,
// removed afterwards when the store had none.
func plainUpstreamRun(t *testing.T, d *sql.DB, lineage fs.FS) {
	t.Helper()
	ctx := context.Background()
	_, had := ledgertest.Meta(t, d)[forktrack.TransitionKey]
	if !had {
		if _, err := d.ExecContext(ctx, `INSERT INTO schema_meta(key, value) VALUES (?, 'staging')`, forktrack.TransitionKey); err != nil {
			t.Fatal(err)
		}
	}
	if err := runMigrationsTracks(ctx, d, defaultMigrationLockWait, lineage, lateSteps, nil); err != nil {
		t.Fatalf("plain upstream binary: %v", err)
	}
	if !had {
		if _, err := d.ExecContext(ctx, `DELETE FROM schema_meta WHERE key = ?`, forktrack.TransitionKey); err != nil {
			t.Fatal(err)
		}
	}
}

// thisBuildOn runs this build's runner with lineage as its upstream track
// and the embedded fork track.
func thisBuildOn(t *testing.T, d *sql.DB, lineage fs.FS) {
	t.Helper()
	if err := runMigrationsTracks(context.Background(), d, defaultMigrationLockWait, lineage, lateSteps, forkmigrations.Files); err != nil {
		t.Fatalf("this build: %v", err)
	}
}

func stagePreTrackStore(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	d := ledgertest.OpenRaw(t)
	if err := runMigrationsTracks(ctx, d, defaultMigrationLockWait, preTrackLineage(t), lateSteps, nil); err != nil {
		t.Fatalf("pre-track fork build: %v", err)
	}
	meta := ledgertest.Meta(t, d)
	if meta[migplan.VersionKey] != "263" || meta[migplan.StepKey(262)] != migplan.RecordApplied || meta[migplan.StepKey(263)] != migplan.RecordApplied {
		t.Fatalf("staged pre-track store: version %q, 262 %q, 263 %q", meta[migplan.VersionKey], meta[migplan.StepKey(262)], meta[migplan.StepKey(263)])
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO telemetry_staged (install_id, seq, event, payload, created_at, dedup_key) VALUES ('inst-a', 1, 'token_use', '{}', '2026-11-28T00:00:00Z', 'k1')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return d
}

// schemaOf is the store's schema as sqlite_master holds it.
func schemaOf(t *testing.T, d *sql.DB) string {
	t.Helper()
	rows, err := d.Query(`SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var typ, name, tbl, text string
		if err := rows.Scan(&typ, &name, &tbl, &text); err != nil {
			t.Fatal(err)
		}
		b.WriteString(typ + " " + name + " " + tbl + "\n" + text + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestForkTrackTransitionOnDeployedStore stages the store sb's live node and
// SandHold node stores are (the fork's rail recorded as upstream 262/263,
// version 263) and proves this build moves the rail to the fork track
// without running it again: the 262/263 records are gone, F001/F002 are
// recorded applied, the version record is back at 261, the staged row is
// kept, the schema equals a fresh store's and the store settles.
func TestForkTrackTransitionOnDeployedStore(t *testing.T) {
	ctx := context.Background()
	d := stagePreTrackStore(t)
	before := schemaOf(t, d)

	// This build's runner over the lineage those stores had (through 261):
	// the transition alone. The real lineage (upstream's own 262) follows
	// at the end.
	through261 := lineageThrough(t, 261)
	thisBuildOn(t, d, through261)
	meta := ledgertest.Meta(t, d)
	for _, v := range []int{262, 263} {
		if got, ok := meta[migplan.StepKey(v)]; ok {
			t.Errorf("upstream-lineage record %d survived the transition (%q)", v, got)
		}
	}
	assertForkTrackApplied(t, meta)
	if got := meta[forktrack.TransitionKey]; got != "262->F001,263->F002" {
		t.Errorf("transition marker = %q", got)
	}
	if got := meta[migplan.VersionKey]; got != "261" {
		t.Errorf("version record = %q, want 261", got)
	}
	// F002's ALTER would raise its declared tolerance if it ran again.
	if got, ok := meta[toleratedMigrationKeyPrefix+"F002_telemetry_staged_dedup.sql"]; ok {
		t.Errorf("F002 ran again on a store that already had it (%q)", got)
	}
	if after := schemaOf(t, d); after != before {
		t.Errorf("transition changed the schema:\nbefore %s\nafter  %s", before, after)
	}
	fresh := ledgertest.OpenRaw(t)
	thisBuildOn(t, fresh, through261)
	if got, want := schemaOf(t, d), schemaOf(t, fresh); got != want {
		t.Errorf("transitioned schema differs from a fresh store's:\ngot  %s\nwant %s", got, want)
	}
	var staged int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_staged WHERE dedup_key = 'k1'`).Scan(&staged); err != nil || staged != 1 {
		t.Errorf("staged telemetry row lost: n=%d err=%v", staged, err)
	}
	thisBuildOn(t, d, through261)
	if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
		t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
	}

	// This build with the real lineage: upstream's own 262
	// (cloud_relay_state) runs once, the fork track stays as it is, and the
	// store equals a fresh one and settles.
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("runMigrations: %v", err)
	}
	meta = ledgertest.Meta(t, d)
	if got := meta[migplan.StepKey(262)]; got != migplan.RecordApplied || !tableExists(t, d, "cloud_relay_state") {
		t.Errorf("upstream 262 record %q, cloud_relay_state present %v; want applied, present", got, tableExists(t, d, "cloud_relay_state"))
	}
	assertForkTrackApplied(t, meta)
	if got := meta[forktrack.TransitionKey]; got != "262->F001,263->F002" {
		t.Errorf("transition marker = %q", got)
	}
	freshNow := ledgertest.OpenRaw(t)
	if err := runMigrations(ctx, freshNow); err != nil {
		t.Fatal(err)
	}
	if got, want := schemaOf(t, d), schemaOf(t, freshNow); got != want {
		t.Errorf("upgraded schema differs from a fresh store's:\ngot  %s\nwant %s", got, want)
	}
	if plan, err := PlanMigrations(ctx, d); err != nil || !plan.Noop() || forkTrackPending(ctx, d, forkmigrations.Files) {
		t.Errorf("plan after upgrade = %+v (%v), want a no-op", plan, err)
	}
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("second runMigrations: %v", err)
	}
	if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
		t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
	}
}

// TestForkTrackPreTrackStoreMeetsUpstream262 covers the deployed store's
// shape meeting upstream's real 262 (1.45, cloud_relay_state) and 263
// (1.48.1, org_enrolment_grant.owner_managed): through a
// plain upstream binary first (which reads the fork's 262/263 as recorded
// and skips its own 262 and 263) and then this build. The fork's records
// move to the fork track (neither upstream object is present, so both
// records are the fork's) and upstream's 262 and 263 run late, once.
func TestForkTrackPreTrackStoreMeetsUpstream262(t *testing.T) {
	ctx := context.Background()
	d := stagePreTrackStore(t)
	plainUpstreamRun(t, d, upstreamLineage(t))
	if tableExists(t, d, "cloud_relay_state") {
		t.Fatal("staging: a plain upstream binary should skip its 262 over the fork's record")
	}
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("runMigrations: %v", err)
	}
	meta := ledgertest.Meta(t, d)
	if got := meta[migplan.StepKey(262)]; got != migplan.RecordApplied || !tableExists(t, d, "cloud_relay_state") {
		t.Errorf("upstream 262 record %q; want applied with cloud_relay_state", got)
	}
	// Upstream 1.48.1 ships its own 263 (org_enrolment_grant.owner_managed):
	// the fork's 263 record moved to F002, and upstream's 263 then ran once.
	if got := meta[migplan.StepKey(263)]; got != migplan.RecordApplied || !columnExists(t, d, "org_enrolment_grant", "owner_managed") {
		t.Errorf("upstream 263 record %q; want applied with org_enrolment_grant.owner_managed", got)
	}
	assertForkTrackApplied(t, meta)
	if got := meta[forktrack.TransitionKey]; got != "262->F001,263->F002" {
		t.Errorf("transition marker = %q", got)
	}
	if err := runMigrations(ctx, d); err != nil {
		t.Fatalf("second runMigrations: %v", err)
	}
	if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
		t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
	}
}

// TestUpstreamCollisionsHaveProbes pins upstreamCollisions: every
// generation next and transition source that upstream's lineage now uses
// has a probe row, and each row's object is absent through the step before
// and present after upstream's step (so the probe really tells upstream's
// step from the fork's).
func TestUpstreamCollisionsHaveProbes(t *testing.T) {
	ctx := context.Background()
	entries, err := readMigrationEntries()
	if err != nil {
		t.Fatal(err)
	}
	upstream := map[int]bool{}
	for _, e := range entries {
		upstream[e.version] = true
	}
	probed := map[int]forktrack.UpstreamStep{}
	for _, st := range upstreamCollisions {
		probed[st.Number] = st
	}
	var collided []int
	for _, g := range forkGenerations {
		if g.marker != 0 {
			collided = append(collided, g.next)
		}
	}
	for _, mv := range forkTrackTransition.Moves {
		collided = append(collided, mv.From)
	}
	for _, n := range collided {
		if _, ok := probed[n]; upstream[n] && !ok {
			t.Errorf("upstream now ships step %d, a number the fork once recorded: add its object to upstreamCollisions", n)
		}
	}
	for _, st := range upstreamCollisions {
		if !upstream[st.Number] {
			t.Errorf("upstreamCollisions names %d, which upstream's lineage does not have", st.Number)
			continue
		}
		for _, through := range []int{st.Number - 1, st.Number} {
			d := ledgertest.OpenRaw(t)
			if err := nodeRunner(ctx, d, lineageThrough(t, through), lateSteps); err != nil {
				t.Fatal(err)
			}
			conn, err := d.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ran, err := sqlitetrack.UpstreamRan(ctx, conn, []forktrack.UpstreamStep{st})
			_ = conn.Close()
			if err != nil {
				t.Fatal(err)
			}
			if want := through == st.Number; ran[st.Number] != want {
				t.Errorf("probe %+v on upstream through %d = %v, want %v", st, through, ran[st.Number], want)
			}
		}
	}
}

// TestForkTrackTransitionLaterUpstream covers the deployed store meeting a
// later upstream release that ships its own 262-264: through this build
// directly, and after a plain upstream binary ran on it first (which reads
// 262/263 as recorded and skips them). Either way upstream's 262-264 each
// run exactly once and the fork track stays recorded.
func TestForkTrackTransitionLaterUpstream(t *testing.T) {
	for _, plainFirst := range []bool{false, true} {
		name := "this build first"
		if plainFirst {
			name = "plain upstream binary first"
		}
		t.Run(name, func(t *testing.T) {
			d := stagePreTrackStore(t)
			if plainFirst {
				plainUpstreamRun(t, d, laterUpstreamLineage(t))
				if tableExists(t, d, "upstream_later_262") || !tableExists(t, d, "upstream_later_264") {
					t.Fatal("staging: a plain upstream binary should skip the recorded 262/263 and run 264")
				}
			}
			thisBuildOn(t, d, laterUpstreamLineage(t))
			for _, n := range []string{"262", "263", "264"} {
				if !tableExists(t, d, "upstream_later_"+n) {
					t.Errorf("upstream's %s did not run", n)
				}
			}
			meta := ledgertest.Meta(t, d)
			for _, v := range []int{262, 263, 264} {
				if got := meta[migplan.StepKey(v)]; got != migplan.RecordApplied {
					t.Errorf("upstream step %d record = %q, want applied", v, got)
				}
			}
			if got := meta[migplan.VersionKey]; got != "264" {
				t.Errorf("version record = %q, want 264", got)
			}
			assertForkTrackApplied(t, meta)
			thisBuildOn(t, d, laterUpstreamLineage(t))
			if after := ledgertest.Meta(t, d); !mapsEqual(meta, after) {
				t.Errorf("second run changed schema_meta:\nbefore %v\nafter  %v", meta, after)
			}
		})
	}
}

// TestForkTrackStoreUnderPlainUpstream covers a store already on the fork
// track (transitioned, or created by this build) that a plain upstream
// binary with its own 262-264 opens next, and then this build again:
// upstream's steps run once under the plain binary, this build never
// reconciles again (it would re-run a plain CREATE TABLE and fail), and the
// fork track records stay.
func TestForkTrackStoreUnderPlainUpstream(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage func(t *testing.T) *sql.DB
	}{
		{"transitioned", func(t *testing.T) *sql.DB {
			d := stagePreTrackStore(t)
			thisBuildOn(t, d, lineageThrough(t, 261))
			return d
		}},
		{"fresh", func(t *testing.T) *sql.DB {
			// A store this build created while upstream's head was 261.
			d := ledgertest.OpenRaw(t)
			thisBuildOn(t, d, lineageThrough(t, 261))
			meta := ledgertest.Meta(t, d)
			if _, ok := meta[forktrack.TransitionKey]; ok {
				t.Fatal("a fresh store has a transition marker")
			}
			if meta[migplan.VersionKey] != "261" {
				t.Fatalf("fresh version = %q, want 261", meta[migplan.VersionKey])
			}
			assertForkTrackApplied(t, meta)
			return d
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.stage(t)
			if err := runMigrationsTracks(context.Background(), d, defaultMigrationLockWait, laterUpstreamLineage(t), lateSteps, nil); err != nil {
				t.Fatalf("plain upstream binary: %v", err)
			}
			for _, n := range []string{"262", "263", "264"} {
				if !tableExists(t, d, "upstream_later_"+n) {
					t.Errorf("plain upstream binary did not run its %s", n)
				}
			}
			before := ledgertest.Meta(t, d)
			thisBuildOn(t, d, laterUpstreamLineage(t))
			after := ledgertest.Meta(t, d)
			if !mapsEqual(before, after) {
				t.Errorf("this build changed schema_meta:\nbefore %v\nafter  %v", before, after)
			}
			assertForkTrackApplied(t, after)
		})
	}
}

// TestForkTrackOnUpstreamStore covers a store only upstream binaries
// migrated, with and without upstream's own 262-264: this build runs the
// fork track there (applied, never adopted), writes no transition marker and
// leaves upstream's records alone.
func TestForkTrackOnUpstreamStore(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lineage func(t *testing.T) fstest.MapFS
	}{
		{"upstream head 261", func(t *testing.T) fstest.MapFS { return lineageThrough(t, 261) }},
		{"upstream's own 262-264 (synthetic)", laterUpstreamLineage},
		{"upstream's current lineage (its real 262)", upstreamLineage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := ledgertest.OpenRaw(t)
			lineage := tc.lineage(t)
			if err := runMigrationsTracks(context.Background(), d, defaultMigrationLockWait, lineage, lateSteps, nil); err != nil {
				t.Fatal(err)
			}
			if tableExists(t, d, forkProbeTable) {
				t.Fatal("staging: an upstream store holds the fork's table")
			}
			before := ledgertest.Meta(t, d)
			thisBuildOn(t, d, lineage)
			after := ledgertest.Meta(t, d)
			assertForkTrackApplied(t, after)
			if _, ok := after[forktrack.TransitionKey]; ok {
				t.Error("transition marker written on an upstream store")
			}
			for k, v := range before {
				if after[k] != v {
					t.Errorf("upstream record %s changed: %q -> %q", k, v, after[k])
				}
			}
			if !tableExists(t, d, forkProbeTable) {
				t.Error("fork track did not create telemetry_staged")
			}
		})
	}
}

// TestForkTrackFilesAreClosed pins the node fork track: its steps, in
// order. A step is never edited or removed once a store ran it; a new one is
// the next F number.
func TestForkTrackFilesAreClosed(t *testing.T) {
	steps, err := forktrack.Steps(forkmigrations.Files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range steps {
		got = append(got, s.File)
	}
	if strings.Join(got, ",") != strings.Join(forkRailFiles, ",") {
		t.Errorf("fork track = %v, want %v (update forkRailFiles and forkTrackTransition together)", got, forkRailFiles)
	}
	if n := len(forkTrackTransition.Moves); n != 2 || forkTrackTransition.Base != 261 {
		t.Errorf("forkTrackTransition changed: %+v; it is pinned to the 262/263 builds", forkTrackTransition)
	}
}
