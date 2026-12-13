package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/migcheck"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
)

// Private fork: the cloud store's fork-owned migration track
// (internal/migplan/forktrack, internal/cloudserver/db/forkmigrations). It
// runs after upstream's steps; its ledger is sbci_fork_migrations (one row
// per applied fork step, like sbci_migrations), which upstream's runner never
// reads.

// forkTrackTransition moves the telemetry lane from 0160, the last number
// the pre-track builds gave it, to fork-track F001, on a store that recorded
// it in sbci_migrations. No deployed store did; the row keeps a dev database
// migratable (upstream's planner refuses a record above its lineage).
var forkTrackTransition = forktrack.Transition{Base: 159, Moves: []forktrack.Move{{From: 160, To: 1}}}

// forkTrackFor returns the fork track for this binary's own lineage, nil for
// a synthetic lineage a test stages.
func forkTrackFor(source fs.FS) fs.FS {
	if f, ok := source.(embed.FS); ok && f == migrations.Files {
		return forkmigrations.Files
	}
	return nil
}

// bootstrapForkLedger creates sbci_fork_migrations; it runs in the ledger
// bootstrap transaction.
func bootstrapForkLedger(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS sbci_fork_migrations (
		version    int PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now(),
		label      text
	)`); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: bootstrap sbci_fork_migrations: %w", err)
	}
	return nil
}

// moveToForkTrack is the transition, in the bootstrap transaction before the
// plan is read: a store with no fork-track row whose sbci_migrations records
// 0160 and that holds the lane's telemetry_installs loses the 0160 row and
// gains fork row 1 (nothing runs again).
func moveToForkTrack(ctx context.Context, tx pgx.Tx) error {
	var started bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sbci_fork_migrations)`).Scan(&started); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read fork ledger: %w", err)
	}
	if started {
		return nil
	}
	var fork bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('telemetry_installs') IS NOT NULL`).Scan(&fork); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: probe telemetry_installs: %w", err)
	}
	if !fork {
		return nil
	}
	ran, err := upstreamRan(ctx, tx)
	if err != nil {
		return err
	}
	for _, mv := range forkTrackTransition.Without(ran).Moves {
		var label *string
		err := tx.QueryRow(ctx, `DELETE FROM sbci_migrations WHERE version = $1 RETURNING label`, mv.From).Scan(&label)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cloudserver/db.Migrate: forget %d: %w", mv.From, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sbci_fork_migrations (version, label) VALUES ($1, $2)`, mv.To, label); err != nil {
			return fmt.Errorf("cloudserver/db.Migrate: record fork step %d: %w", mv.To, err)
		}
	}
	return nil
}

// applyForkTrack runs every fork-track step without a row, ascending, each in
// its own transaction under the advisory lock (begin), and records it.
func applyForkTrack(ctx context.Context, begin func() (pgx.Tx, error), conn interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, track fs.FS,
) error {
	if track == nil {
		return nil
	}
	steps, err := forktrack.Steps(track)
	if err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: fork track: %w", err)
	}
	rows, err := conn.Query(ctx, `SELECT version FROM sbci_fork_migrations`)
	if err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read fork ledger: %w", err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read fork ledger: %w", err)
	}
	recorded := map[int]string{}
	for _, v := range versions {
		recorded[v] = forktrack.RecordApplied
	}
	for _, s := range forktrack.Pending(steps, recorded) {
		if err := applyForkStep(ctx, begin, track, s); err != nil {
			return err
		}
	}
	return nil
}

func applyForkStep(ctx context.Context, begin func() (pgx.Tx, error), track fs.FS, s forktrack.Step) error {
	tx, err := begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var done bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sbci_fork_migrations WHERE version = $1)`, s.Number).Scan(&done); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read fork ledger row %d: %w", s.Number, err)
	}
	if done {
		return nil
	}
	body, err := fs.ReadFile(track, s.File)
	if err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read %s: %w", s.File, err)
	}
	dir, err := migcheck.ReadDirectives(string(body))
	if err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: read directives of %s: %w", s.File, err)
	}
	if dir.NonTransactional {
		return fmt.Errorf("cloudserver/db.Migrate: fork step %s is declared non-transactional; this runner has no non-transactional path", s.File)
	}
	if _, err := tx.Exec(ctx, string(body)); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: apply fork step %s: the step was rolled back and a rerun resumes here: %w", s.File, err)
	}
	var label *string
	if dir.Label != "" {
		label = &dir.Label
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sbci_fork_migrations (version, label) VALUES ($1, $2)`, s.Number, label); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: record fork step %s: %w", s.File, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("cloudserver/db.Migrate: commit fork step %s: %w", s.File, err)
	}
	return nil
}

// upstreamRan reports the transition sources upstream ran itself, so their
// sbci_migrations rows are upstream's steps and stay (planner bug of
// 2026-12-02: an upstream step at a number the fork once used was read as
// the fork's). Upstream's 0160 (availability_assistant_section) adds
// 'assistant' to availability_inputs_section_check; no fork build did.
func upstreamRan(ctx context.Context, tx pgx.Tx) (map[int]bool, error) {
	var ran160 bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE((
		SELECT pg_get_constraintdef(oid) LIKE '%''assistant''%' FROM pg_constraint
		WHERE conrelid = to_regclass('availability_inputs') AND conname = 'availability_inputs_section_check'
	), false)`).Scan(&ran160); err != nil {
		return nil, fmt.Errorf("cloudserver/db.Migrate: probe upstream 0160: %w", err)
	}
	return map[int]bool{160: ran160}, nil
}

// RowsQuerier is the read surface MissingForkSteps accepts (a pool or a tx).
type RowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// MissingForkSteps returns the fork-track steps this binary embeds that the
// database's sbci_fork_migrations does not record, ascending (every step on
// a database with no ledger yet). schema-check, serve and staff serve refuse
// when it is not empty (v1.49.2 review S8): a process must never run
// against a store that is missing a fork step it embeds, such as the link
// and view-token tables of F006. serve and staff serve read the ledger as
// their own roles through F006's read grant, so a store that never ran F006
// answers permission denied here, which they refuse the same way.
func MissingForkSteps(ctx context.Context, q RowsQuerier) ([]forktrack.Step, error) {
	steps, err := forktrack.Steps(forkmigrations.Files)
	if err != nil {
		return nil, fmt.Errorf("cloudserver/db.MissingForkSteps: %w", err)
	}
	rows, err := q.Query(ctx, `SELECT version FROM sbci_fork_migrations`)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return steps, nil
		}
		return nil, fmt.Errorf("cloudserver/db.MissingForkSteps: read sbci_fork_migrations: %w", err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return steps, nil
		}
		return nil, fmt.Errorf("cloudserver/db.MissingForkSteps: read sbci_fork_migrations: %w", err)
	}
	recorded := map[int]string{}
	for _, v := range versions {
		recorded[v] = forktrack.RecordApplied
	}
	return forktrack.Pending(steps, recorded), nil
}

// DescribeForkSteps names steps for an operator ("F006_telemetry_link_view.sql, ...").
func DescribeForkSteps(steps []forktrack.Step) string {
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = s.File
	}
	return strings.Join(names, ", ")
}
