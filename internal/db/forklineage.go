package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strconv"

	"github.com/marmutapp/superbased-observer/internal/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/migplan"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack/sqlitetrack"
)

// Fork lineage (Rahul Raj's fork, merged in v1.49.1).
//
// The fork's telemetry rail ships as two migrations of its own
// (telemetry_staging, telemetry_staged_dedup), numbered after upstream's
// highest. Upstream has four times since shipped DIFFERENT migrations under
// the fork's numbers:
//
//   - Builds before 2026-10-17 ran them as 148/149; upstream later used
//     148 (org_display_policy) and 149 (tool_installs) onward.
//   - Builds from 2026-10-17 to 2026-11-01 ran them as 165/166 (plus 167, the
//     foreign-key child indexes, which upstream later shipped as 211); upstream
//     used 165 (project_commits.patch_fp) onward.
//   - Builds from 2026-11-01 to 2026-11-11 ran them as 212/213; upstream's
//     1.38.0 uses 212 (process_capture_budget) and retired 213.
//   - Builds from 2026-11-11 to 2026-11-25 ran them as 250/251; upstream's
//     1.43 uses 250 (sessions.authority_org_key) and 251
//     (local_session_holds).
//
// A store from one of the first two generations is pre-ledger (its runner
// kept only the 'version' record), so the ledger would adopt upstream's
// same-numbered steps as applied without running them. A store from the third
// or fourth generation has a ledger whose per-step record (212, 250)
// describes the fork's step, so the plan would read upstream's step as
// recorded and skip it.
// reconcileForkLineage rewinds such a store to the last step both lineages
// share, so upstream's steps from there on run. The fork's migrations now
// live at 262/263 (upstream's head is 261): 262 is idempotent and 263
// carries a +observer:tolerate-error directive for the column it restates.
//
// Fork-owned track (2026-11-29). 262/263 were the last upstream numbers the
// fork used: its steps now live in internal/db/forkmigrations as F001/F002
// (internal/migplan/forktrack), recorded as schema_meta "fork_migration:<n>"
// and applied after upstream's steps. forkTrackTransition moves a store's
// 262/263 records there once. A store that holds any fork-track record has
// been through every repair in this file and is never reconciled again:
// upstream's own 262 onward then apply normally.

// forkGeneration is one old numbering of the fork's migrations. A store that
// holds the fork's telemetry_staged table and lacks upstream's first object
// in (base, max] (upstreamTable, or upstreamTable.upstreamColumn when a
// column is named) was written by that generation's builds when its records
// also have the generation's shape: a pre-ledger generation is known by a
// version record in (base, max], a ledgered one by its marker step record.
type forkGeneration struct {
	base           int // last version both lineages shared
	max            int // highest version that generation's builds recorded
	upstreamTable  string
	upstreamColumn string
	// marker is 0 for a pre-ledger generation. For a generation whose builds
	// kept the per-step ledger it is the fork step in (base, max] whose
	// record identifies the generation, whatever the version record says.
	// 213 is a number upstream retired (P-247), so no upstream release
	// records it; an unreleased upstream build that did has no
	// telemetry_staged table.
	marker int
	// next is the first step of the numbering that replaced a ledgered
	// generation. A store with a 'migration:<next>' record has been through
	// this reconcile and is never rewound again. It never changes, even when
	// the fork is renumbered again.
	next int
}

// forkGenerations is walked top-down; the ranges do not overlap.
var forkGenerations = []forkGeneration{
	{base: 147, max: 149, upstreamTable: "tool_installs"},                               // fork steps as 148/149
	{base: 164, max: 167, upstreamTable: "project_commits", upstreamColumn: "patch_fp"}, // fork steps as 165-167
	// fork steps as 212/213, ledgered. Upstream's 212 adds process_runs
	// columns with plain ALTERs, so a store that already holds them must not
	// run it again.
	{base: 211, max: 213, upstreamTable: "process_runs", upstreamColumn: "capture_class", marker: 213, next: 250},
	// fork steps as 250/251, ledgered. Upstream's 250 adds
	// sessions.authority_org_key with a plain ALTER, so a store that already
	// holds it must not run it again. Marker 250 is also upstream's record;
	// the telemetry_staged probe tells the lineages apart.
	{base: 249, max: 251, upstreamTable: "sessions", upstreamColumn: "authority_org_key", marker: 250, next: 262},
}

// forkTrackTransition moves the fork's steps from the last numbers the
// pre-track builds used (262/263, builds of 2026-11-25 to 2026-11-29) into
// the fork-owned track. It never changes: a store still on those records
// can turn up at any later upgrade.
var forkTrackTransition = forktrack.Transition{
	Base:  261,
	Moves: []forktrack.Move{{From: 262, To: 1}, {From: 263, To: 2}},
}

// upstreamCollisions are upstream's own steps at numbers the fork's
// pre-track builds once recorded (a generation's next, a transition source),
// each with the object it creates. A record at such a number on a store that
// holds the object is upstream's step, not the fork's: it neither shows that
// a store left an old generation nor moves to the fork track. Every
// generation next and transition source that upstream's lineage now uses
// needs a row here (TestUpstreamCollisionsHaveProbes).
var upstreamCollisions = []forktrack.UpstreamStep{
	{Number: 250, Table: "sessions", Column: "authority_org_key"},        // gen 3's next
	{Number: 262, Table: "cloud_relay_state"},                            // gen 4's next, transition source (upstream 1.45)
	{Number: 263, Table: "org_enrolment_grant", Column: "owner_managed"}, // transition source (upstream 1.48.1)
}

// forkProbeTable is the fork-only object every fork generation created: a
// store without it never ran the fork's steps.
const forkProbeTable = "telemetry_staged"

// Planner fork (observer_planner, v1.49.2 PLN-5). Rahul Raj's observer_planner
// fork has node steps of its own (the Daily Briefing, analysis calls, turn
// kinds, licence usage, router_decisions columns, the summaries index, then
// the telemetry rail) and numbered them under upstream numbers too: 078-085,
// 164-170, 212-218, 249-257 and 262-270, then, since 2026-11-29, a fork-owned
// track F001-F009 recorded under this build's own keys (fork_migration:<n>).
// This build reads a planner store's records as its own: fork_migration:1
// and :2 (the planner's briefing_snapshots and analysis_calls) as its
// telemetry steps, and the numbered records as upstream steps that ran, so
// it would skip steps without a word. Only the planner knows its steps, so
// nothing here can repair such a store: the runner refuses it before
// anything runs and changes nothing, on every open (the daemon, the CLI and
// each hook process: lead ruling, v1.49.2 round 3). A hook that opens the
// database before it judges (the Codex and Cursor tool gates) then fails
// closed on a node with guard enforcement in force; the Claude Code gates
// judge without this open and lose only their record. The refusal says
// what can be done today: keep using the
// observer_planner build with that database, or stop every observer_planner
// process and move the file aside with its -wal and -shm files, so this build
// starts a fresh one (the moved file keeps its data; a planner process still
// holding the database open would share its WAL with the fresh store, which
// SQLite documents as corrupting). A store v1.49.1
// already moved (its 262/263 records became fork_migration:1/2) is refused
// too: those were the planner's steps, not this build's.
//
// A planner store is one that holds plannerProbeTable, which no step of this
// build creates (TestPlannerProbeTableIsForkOnly). It is refused unless it
// carries plannerRemapKey. That key is this build's PROPOSAL, pending the
// fork maintainer (Rahul Raj): the record a planner build that has moved its
// steps off this build's keys would write on the stores it remaps. No
// observer_planner build writes it yet, so the refusal does not offer it.
const (
	plannerProbeTable = "briefing_snapshots"
	plannerRemapKey   = "fork_migration_planner_remap"
)

// errPlannerForkStore is the refusal's sentinel; refusePlannerFork wraps it
// with the shape it found.
var errPlannerForkStore = errors.New("this store was written by the observer_planner fork")

// plannerRecords is what refusePlannerFork reads of a planner store's
// fork-track records.
type plannerRecords struct {
	trackStep1 bool // fork_migration:1 is recorded
	track      bool // any fork_migration:<n> record or the transition marker
}

// plannerShapes names the shape of a planner store without plannerRemapKey,
// walked top-down; the first row that matches names the refusal. Every such
// store is refused, whatever its shape.
var plannerShapes = []struct {
	matches func(plannerRecords) bool
	shape   string
}{
	{
		matches: func(r plannerRecords) bool { return r.trackStep1 },
		shape:   "it records fork_migration:1, a key the planner's own track and this build's telemetry step both use, so this build cannot tell whose step ran",
	},
	{
		matches: func(r plannerRecords) bool { return !r.track },
		shape:   "it has no fork-track record, so its numbered records (078-085, 164-170, 212-218, 249-257 or 262-270) read here as upstream steps that ran",
	},
	{
		matches: func(plannerRecords) bool { return true },
		shape:   "it holds fork-track records this build cannot attribute",
	},
}

// queryer is what refusePlannerFork reads through: *sql.DB on the runner's
// lock-free fast path, *sql.Conn inside the migration transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// refusePlannerFork returns an error wrapping errPlannerForkStore when q is
// a planner store without plannerRemapKey, and nil otherwise. It only reads,
// so runMigrations calls it before its fast path too: a planner store's
// records can make the plan read as complete, and the fast path would then
// return before reconcileForkLineage runs.
func refusePlannerFork(ctx context.Context, q queryer) error {
	var n int
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, plannerProbeTable,
	).Scan(&n); err != nil {
		return fmt.Errorf("db.refusePlannerFork: probe: %w", err)
	}
	if n == 0 {
		return nil
	}
	rows, err := q.QueryContext(ctx, `SELECT key FROM schema_meta WHERE key LIKE ?`, forktrack.LikePattern)
	if err != nil {
		return fmt.Errorf("db.refusePlannerFork: read records: %w", err)
	}
	defer rows.Close()
	var r plannerRecords
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return fmt.Errorf("db.refusePlannerFork: read records: %w", err)
		}
		if k == plannerRemapKey {
			return nil
		}
		if step, ok := forktrack.ParseKey(k); ok || k == forktrack.TransitionKey {
			r.track = true
			r.trackStep1 = r.trackStep1 || step == 1
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("db.refusePlannerFork: read records: %w", err)
	}
	for _, s := range plannerShapes {
		if s.matches(r) {
			return fmt.Errorf("db.refusePlannerFork: %w (it holds %s and no %s record, and %s); nothing was changed. Keep using the observer_planner build with this database, or stop every observer_planner process and move the database file aside together with its -wal and -shm files (it keeps its data) so this build starts a fresh one",
				errPlannerForkStore, plannerProbeTable, plannerRemapKey, s.shape)
		}
	}
	return nil
}

// reconcileForkLineage repairs a store an older fork build migrated under
// upstream numbers, inside the caller's migration transaction, so a failure
// later in the batch rolls the repair back too: an old renumbered
// generation is rewound to its base, and the last one (262/263) is moved to
// the fork track. An upstream store, a store this build already reconciled
// (it holds fork-track records), or a fresh database is untouched. A store
// the observer_planner fork wrote is refused first (refusePlannerFork): its
// fork-track records would otherwise read as this build's.
func reconcileForkLineage(ctx context.Context, conn *sql.Conn) error {
	if err := refusePlannerFork(ctx, conn); err != nil {
		return err
	}
	started, err := forkTrackStarted(ctx, conn)
	if err != nil {
		return err
	}
	if started {
		return nil
	}
	ran, err := sqlitetrack.UpstreamRan(ctx, conn, upstreamCollisions)
	if err != nil {
		return fmt.Errorf("db.reconcileForkLineage: %w", err)
	}
	if err := reconcileOldGenerations(ctx, conn, ran); err != nil {
		return err
	}
	return moveToForkTrack(ctx, conn, ran)
}

// reconcileOldGenerations rewinds a store written by one of forkGenerations
// to that generation's base. ran lists the collided numbers whose record is
// upstream's own step (upstreamCollisions).
func reconcileOldGenerations(ctx context.Context, conn *sql.Conn, ran map[int]bool) error {
	var ledgered int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_meta WHERE key = ?`, migplan.HorizonKey,
	).Scan(&ledgered); err != nil {
		return fmt.Errorf("db.reconcileForkLineage: probe ledger: %w", err)
	}
	var raw string
	err := conn.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = 'version'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("db.reconcileForkLineage: read version: %w", err)
	}
	applied, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("db.reconcileForkLineage: version %q: %w", raw, err)
	}
	for i, g := range forkGenerations {
		if (g.marker != 0) != (ledgered > 0) {
			continue
		}
		matches, err := g.wrote(ctx, conn, applied, movedKeys(i, ran))
		if err != nil {
			return err
		}
		if !matches {
			continue
		}
		fork, err := objectExists(ctx, conn, forkProbeTable, "")
		if err != nil {
			return fmt.Errorf("db.reconcileForkLineage: probe: %w", err)
		}
		upstream, err := objectExists(ctx, conn, g.upstreamTable, g.upstreamColumn)
		if err != nil {
			return fmt.Errorf("db.reconcileForkLineage: probe: %w", err)
		}
		if !fork || upstream {
			return nil // an upstream store in this range: nothing to reconcile
		}
		return g.rewind(ctx, conn, applied)
	}
	return nil
}

// wrote reports whether the store's records have the shape g's builds left:
// a version record in (base, max] for a pre-ledger generation, the marker
// step record without any of moved (the fork's records of a later
// numbering, movedKeys) for a ledgered one.
func (g forkGeneration) wrote(ctx context.Context, conn *sql.Conn, applied int, moved []string) (bool, error) {
	if g.marker == 0 {
		return applied > g.base && applied <= g.max, nil
	}
	var marker int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_meta WHERE key = ?`, migplan.StepKey(g.marker),
	).Scan(&marker); err != nil {
		return false, fmt.Errorf("db.reconcileForkLineage: probe marker: %w", err)
	}
	if marker == 0 {
		return false, nil
	}
	for _, k := range moved {
		var n int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_meta WHERE key = ?`, k).Scan(&n); err != nil {
			return false, fmt.Errorf("db.reconcileForkLineage: probe %s: %w", k, err)
		}
		if n > 0 {
			return false, nil
		}
	}
	return true, nil
}

// movedKeys are the records that show a store has left the ledgered
// generation at index i: its own next and the next of every later ledgered
// generation (a later fork build's reconcile re-ran upstream's step at an
// earlier next, so that record alone can be upstream's), each only while it
// is the fork's record, not upstream's own step at that number (ran).
func movedKeys(i int, ran map[int]bool) []string {
	var out []string
	for _, g := range forkGenerations[i:] {
		if g.marker != 0 && !ran[g.next] {
			out = append(out, migplan.StepKey(g.next))
		}
	}
	return out
}

// rewind makes the plan run upstream's steps in (base, max]. A pre-ledger
// store gets its version record set to base, which becomes the ledger
// horizon. A ledgered store loses the fork's per-step records for the range;
// its version record goes back to base only when it is still inside the
// range, because a version record above the highest remaining step record
// would otherwise read as "a pre-ledger runner advanced the version record"
// (migplan's horizon rule) and adopt the range instead of running it.
func (g forkGeneration) rewind(ctx context.Context, conn *sql.Conn, applied int) error {
	if g.marker != 0 {
		for v := g.base + 1; v <= g.max; v++ {
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM schema_meta WHERE key = ?`, migplan.StepKey(v),
			); err != nil {
				return fmt.Errorf("db.reconcileForkLineage: forget step %d: %w", v, err)
			}
		}
		if applied > g.max {
			return nil
		}
	}
	if _, err := conn.ExecContext(ctx,
		`UPDATE schema_meta SET value = ? WHERE key = 'version'`, strconv.Itoa(g.base),
	); err != nil {
		return fmt.Errorf("db.reconcileForkLineage: rewind: %w", err)
	}
	return nil
}

// objectExists reports whether table exists, or, when column is named,
// whether table has that column.
func objectExists(ctx context.Context, conn *sql.Conn, table, column string) (bool, error) {
	var n int
	var err error
	if column == "" {
		err = conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
	} else {
		err = conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	}
	return n > 0, err
}

// moveToForkTrack is the transition (forktrack.Transition): on a ledgered
// store that holds the fork's telemetry_staged table and records 262/263 in
// upstream's lineage, it deletes those records, records the same steps as
// fork-track F001/F002 (nothing runs again) and rewinds the version record
// to 261 when it still sits at 262 or 263.
//
// A source upstream ran itself (ran, upstreamCollisions) is upstream's record
// and stays.
func moveToForkTrack(ctx context.Context, conn *sql.Conn, ran map[int]bool) error {
	return sqlitetrack.Transition(ctx, conn, forkTrackTransition.Without(ran), func(ctx context.Context, conn *sql.Conn) (bool, error) {
		return objectExists(ctx, conn, forkProbeTable, "")
	})
}

// forkTrackStarted reports whether the store is already on the fork track.
func forkTrackStarted(ctx context.Context, conn *sql.Conn) (bool, error) {
	ok, err := sqlitetrack.Started(ctx, conn)
	if err != nil {
		return false, fmt.Errorf("db.reconcileForkLineage: %w", err)
	}
	return ok, nil
}

// forkTrackFor returns the fork track that goes with an upstream lineage:
// the embedded one for this binary's own lineage, nil for a synthetic
// lineage a test stages (an old fork build or a plain upstream binary,
// neither of which had the track).
func forkTrackFor(source fs.FS) fs.FS {
	if f, ok := source.(embed.FS); ok && f == migrations.Files {
		return forkmigrations.Files
	}
	return nil
}

// forkTrackPending reports whether the fork track has a step without a
// record on db; any read error reports pending.
func forkTrackPending(ctx context.Context, db *sql.DB, track fs.FS) bool {
	return sqlitetrack.Pending(ctx, db, track)
}

// applyForkTrack runs every fork-track step without a record, ascending,
// inside the caller's migration transaction, after upstream's steps, and
// records each as fork_migration:<n> = applied. A step's declared tolerance
// (+observer:tolerate-error) is honoured only for the files forkTolerances
// lists; the numbered lineage never honours one.
func applyForkTrack(ctx context.Context, conn *sql.Conn, track fs.FS) error {
	if err := sqlitetrack.Apply(ctx, conn, track, func(file, body string) error {
		return execForkStep(ctx, conn, file, body)
	}); err != nil {
		return fmt.Errorf("db.runMigrations: %w", err)
	}
	return nil
}
