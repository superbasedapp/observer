package db

import (
	"context"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg/pgthrow"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
)

func forkRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool) map[int]string {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT version, COALESCE(label, '') FROM sbci_fork_migrations`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var v int
		var l string
		if err := rows.Scan(&v, &l); err != nil {
			t.Fatal(err)
		}
		out[v] = l
	}
	return out
}

// assistantSection reports whether upstream's 0160 ran: its
// availability_inputs CHECK admits the 'assistant' section.
func assistantSection(t *testing.T, ctx context.Context, pool *pgxpool.Pool) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT COALESCE((SELECT pg_get_constraintdef(oid) LIKE '%''assistant''%' FROM pg_constraint
		WHERE conrelid = to_regclass('availability_inputs') AND conname = 'availability_inputs_section_check'), false)`).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestCloudForkTrackKeepsUpstream0160: a store whose 0160 row is upstream's
// own step (it ran availability_assistant_section) keeps that row even when
// it holds the lane's probe table and no fork row: the transition moves only
// the fork's record (planner bug of 2026-12-02).
func TestCloudForkTrackKeepsUpstream0160(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	pool := pgthrow.NewEmptyDB(t, "sbci_forktrack_up160_")
	// A copy of the lineage, so the runner sees a plain upstream build (no
	// fork track: forkTrackFor answers nil for anything but the embedded FS).
	plain := fstest.MapFS{}
	des, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".sql") {
			b, err := fs.ReadFile(migrations.Files, de.Name())
			if err != nil {
				t.Fatal(err)
			}
			plain[de.Name()] = &fstest.MapFile{Data: b}
		}
	}
	entries, err := readEntriesFrom(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateEntriesRetrying(ctx, pool, plain, entries); err != nil {
		t.Fatalf("plain upstream build: %v", err)
	}
	if !upstreamRecorded(t, ctx, pool, 160) || !assistantSection(t, ctx, pool) {
		t.Fatal("staging: upstream's 0160 should have run")
	}
	// The lane's probe object without its record: what the transition keys on.
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS telemetry_installs (install_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := bootstrapForkLedger(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := moveToForkTrack(ctx, tx); err != nil {
		t.Fatalf("moveToForkTrack: %v", err)
	}
	var row160, forkRowsN int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM sbci_migrations WHERE version = 160), (SELECT count(*) FROM sbci_fork_migrations)`).Scan(&row160, &forkRowsN); err != nil {
		t.Fatal(err)
	}
	if row160 != 1 || forkRowsN != 0 {
		t.Errorf("after the transition: upstream 0160 rows %d, fork rows %d; want 1, 0", row160, forkRowsN)
	}
}

func upstreamRecorded(t *testing.T, ctx context.Context, pool *pgxpool.Pool, version int) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sbci_migrations WHERE version = $1)`, version).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestCloudForkTrack: a fresh store runs the fork track after upstream's
// steps (fork row 1, no 0160 row, version at upstream's head); a store a
// pre-track build migrated (the lane recorded as 0160) moves the row to the
// fork ledger without running the step again, and a rerun changes nothing.
func TestCloudForkTrack(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	head, err := MaxEmbeddedVersion()
	if err != nil {
		t.Fatal(err)
	}

	fresh := pgthrow.NewEmptyDB(t, "sbci_forktrack_fresh_")
	if err := Migrate(ctx, fresh); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if rows := forkRows(t, ctx, fresh); !maps.Equal(rows, wantForkLabels) {
		t.Errorf("fresh fork ledger = %v, want %v", rows, wantForkLabels)
	}
	if v, err := Version(ctx, fresh); err != nil || v != head {
		t.Errorf("fresh version = %d (%v), want upstream's head %d", v, err, head)
	}

	pre := pgthrow.NewEmptyDB(t, "sbci_forktrack_pre_")
	old := fstest.MapFS{}
	des, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range des {
		// The pre-track builds ran upstream through 0159 and the lane as
		// 0160; upstream's own 0160 onward (2026-12-02 sync) came later.
		if v, err := strconv.Atoi(strings.SplitN(de.Name(), "_", 2)[0]); strings.HasSuffix(de.Name(), ".sql") && err == nil && v <= 159 {
			b, err := fs.ReadFile(migrations.Files, de.Name())
			if err != nil {
				t.Fatal(err)
			}
			old[de.Name()] = &fstest.MapFile{Data: b}
		}
	}
	lane, err := fs.ReadFile(forkmigrations.Files, "F001_telemetry_lane.sql")
	if err != nil {
		t.Fatal(err)
	}
	old["0160_telemetry_lane.sql"] = &fstest.MapFile{Data: lane}
	entries, err := readEntriesFrom(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateEntriesRetrying(ctx, pre, old, entries); err != nil {
		t.Fatalf("pre-track build: %v", err)
	}
	if !upstreamRecorded(t, ctx, pre, 160) {
		t.Fatal("staging: 0160 not recorded")
	}
	if _, err := pre.Exec(ctx, `INSERT INTO telemetry_installs (install_id, public_key, thumbprint) VALUES ('inst-0123456789ab', decode(repeat('00', 32), 'hex'), 'tp1')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var appliedAt time.Time
	if err := pre.QueryRow(ctx, `SELECT applied_at FROM sbci_migrations WHERE version = 160`).Scan(&appliedAt); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pre); err != nil {
		t.Fatalf("Migrate on a pre-track store: %v", err)
	}
	// The lane's 0160 row moved to the fork ledger, and upstream's own 0160
	// then ran late (its row is upstream's, with 'assistant' in the CHECK).
	if !upstreamRecorded(t, ctx, pre, 160) || !assistantSection(t, ctx, pre) {
		t.Error("upstream's own 0160 did not run after the transition")
	}
	if rows := forkRows(t, ctx, pre); !maps.Equal(rows, wantForkLabels) {
		t.Errorf("fork ledger = %v, want %v", rows, wantForkLabels)
	}
	var n int
	if err := pre.QueryRow(ctx, `SELECT count(*) FROM telemetry_installs`).Scan(&n); err != nil || n != 1 {
		t.Errorf("telemetry_installs rows = %d (%v), want 1", n, err)
	}
	if err := Migrate(ctx, pre); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if rows := forkRows(t, ctx, pre); !maps.Equal(rows, wantForkLabels) {
		t.Errorf("second run changed the fork ledger: %v", rows)
	}
	steps, err := forktrack.Steps(forkmigrations.Files)
	files := make([]string, 0, len(steps))
	for _, st := range steps {
		files = append(files, st.File)
	}
	if err != nil || !slices.Equal(files, wantForkFiles) {
		t.Errorf("cloud fork track = %v (%v), want %v", files, err, wantForkFiles)
	}
}

// wantForkFiles is the cloud fork track in order, and wantForkLabels each
// step's recorded label (F003 is a contract step: its REVOKE; F005 is one:
// its REVOKE of F001's grants and the row-level security it enables; F006 is
// one: its REVOKEs of PUBLIC's default privileges).
var (
	wantForkFiles = []string{
		"F001_telemetry_lane.sql", "F002_signup_acceptance.sql", "F003_staff_device_login.sql",
		"F004_staff_deletion_resume.sql", "F005_telemetry_install_rls.sql",
		"F006_telemetry_link_view.sql",
	}
	wantForkLabels = map[int]string{1: "contract", 2: "expand", 3: "contract", 4: "contract", 5: "contract", 6: "contract"}
)

// migrateEntriesRetrying is migrateEntries with Migrate's transient-DDL retry:
// these tests run in parallel with the package's other migrating tests, and
// 0001's cluster-global role DDL can raise "tuple concurrently updated"
// (SQLSTATE XX000), which Postgres says to retry. A failed attempt rolled back
// only its own step and a retry resumes at the first unrecorded one.
func migrateEntriesRetrying(ctx context.Context, pool *pgxpool.Pool, source fs.FS, entries []entry) error {
	const maxAttempts = 8
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err = migrateEntries(ctx, pool, MigrateOptions{}, source, entries)
		if err == nil || !isTransientDDLRace(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(20*(attempt+1)) * time.Millisecond):
		}
	}
	return err
}
