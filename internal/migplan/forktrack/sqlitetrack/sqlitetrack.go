// Package sqlitetrack runs the fork-owned migration track
// (internal/migplan/forktrack) on a SQLite store whose ledger is schema_meta
// (key, value): the node store (internal/db) and the org server's SQLite
// store (internal/orgserver/db). Every function runs on the caller's
// migration connection, inside its transaction.
package sqlitetrack

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"strconv"

	"github.com/marmutapp/superbased-observer/internal/migplan"
	"github.com/marmutapp/superbased-observer/internal/migplan/forktrack"
)

// Queryer is the read surface; *sql.DB, *sql.Conn and *sql.Tx satisfy it.
type Queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Started reports whether the store holds any fork-track record or the
// transition marker: such a store has been through every lineage repair and
// is never reconciled again.
func Started(ctx context.Context, q Queryer) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT key FROM schema_meta WHERE key LIKE ?`, forktrack.LikePattern)
	if err != nil {
		return false, fmt.Errorf("sqlitetrack.Started: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return false, fmt.Errorf("sqlitetrack.Started: %w", err)
		}
		if _, ok := forktrack.ParseKey(k); ok || k == forktrack.TransitionKey {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Records loads the fork track's records.
func Records(ctx context.Context, q Queryer) (map[int]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM schema_meta WHERE key LIKE ?`, forktrack.LikePattern)
	if err != nil {
		return nil, fmt.Errorf("sqlitetrack.Records: %w", err)
	}
	kv, err := scan(rows)
	if err != nil {
		return nil, fmt.Errorf("sqlitetrack.Records: %w", err)
	}
	return forktrack.Records(kv)
}

// Pending reports whether track has a step without a record on q. Any read
// error (a fresh database has no schema_meta) reports pending, so a caller's
// lock-free fast path falls through to its locked path.
func Pending(ctx context.Context, q Queryer, track fs.FS) bool {
	if track == nil {
		return false
	}
	steps, err := forktrack.Steps(track)
	if err != nil {
		return true
	}
	records, err := Records(ctx, q)
	if err != nil {
		return true
	}
	return len(forktrack.Pending(steps, records)) > 0
}

// Transition moves the fork steps a pre-track build recorded under upstream
// numbers into the fork track (forktrack.Transition.Plan): it deletes those
// per-step records, records the same steps as fork_migration:<n> with their
// old value (nothing runs again), writes the transition marker and rewinds
// the version record when the plan says so. It does nothing on a store that
// has no per-step ledger, whose fork-only object isFork does not find, or
// that holds none of the moved records. The caller checks Started first.
func Transition(ctx context.Context, conn *sql.Conn, t forktrack.Transition, isFork func(context.Context, *sql.Conn) (bool, error)) error {
	rows, err := conn.QueryContext(ctx, `SELECT key, value FROM schema_meta`)
	if err != nil {
		return fmt.Errorf("sqlitetrack.Transition: read ledger: %w", err)
	}
	kv, err := scan(rows)
	if err != nil {
		return fmt.Errorf("sqlitetrack.Transition: read ledger: %w", err)
	}
	ledger, err := migplan.ParseLedger(kv)
	if err != nil {
		return fmt.Errorf("sqlitetrack.Transition: %w", err)
	}
	if !ledger.HasHorizon {
		return nil // the last pre-track builds were all ledgered
	}
	fork, err := isFork(ctx, conn)
	if err != nil {
		return fmt.Errorf("sqlitetrack.Transition: probe: %w", err)
	}
	if !fork {
		return nil // an upstream store: records at those numbers are upstream's
	}
	p := t.Plan(ledger.Version, ledger.Steps)
	if len(p.Moved) == 0 {
		return nil
	}
	for _, mv := range p.Moved {
		if _, err := conn.ExecContext(ctx, `DELETE FROM schema_meta WHERE key = ?`, migplan.StepKey(mv.From)); err != nil {
			return fmt.Errorf("sqlitetrack.Transition: forget step %d: %w", mv.From, err)
		}
		if err := upsert(ctx, conn, forktrack.Key(mv.To), p.Records[mv.To]); err != nil {
			return fmt.Errorf("sqlitetrack.Transition: record fork step %d: %w", mv.To, err)
		}
	}
	if err := upsert(ctx, conn, forktrack.TransitionKey, t.Describe(p.Moved)); err != nil {
		return fmt.Errorf("sqlitetrack.Transition: record marker: %w", err)
	}
	if p.WriteVersion {
		if err := upsert(ctx, conn, migplan.VersionKey, strconv.Itoa(p.Version)); err != nil {
			return fmt.Errorf("sqlitetrack.Transition: rewind version: %w", err)
		}
	}
	return nil
}

// UpstreamRan probes each of steps on a SQLite store and reports the numbers
// whose object exists: upstream ran its own step there
// (forktrack.UpstreamStep).
func UpstreamRan(ctx context.Context, q Queryer, steps []forktrack.UpstreamStep) (map[int]bool, error) {
	out := map[int]bool{}
	for _, st := range steps {
		query, args := `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, []any{st.Table}
		if st.Column != "" {
			query, args = `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, []any{st.Table, st.Column}
		}
		n, err := count(ctx, q, query, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlitetrack.UpstreamRan: probe upstream %d: %w", st.Number, err)
		}
		if n > 0 {
			out[st.Number] = true
		}
	}
	return out, nil
}

// Apply runs every step of track without a record, ascending, through exec
// (the runner's own statement executor, so a declared tolerance is honoured
// as in upstream's lineage), and records each as applied. A nil track runs
// nothing.
func Apply(ctx context.Context, conn *sql.Conn, track fs.FS, exec func(file, body string) error) error {
	if track == nil {
		return nil
	}
	steps, err := forktrack.Steps(track)
	if err != nil {
		return fmt.Errorf("sqlitetrack.Apply: %w", err)
	}
	records, err := Records(ctx, conn)
	if err != nil {
		return err
	}
	for _, s := range forktrack.Pending(steps, records) {
		body, err := fs.ReadFile(track, s.File)
		if err != nil {
			return fmt.Errorf("sqlitetrack.Apply: read %s: %w", s.File, err)
		}
		if err := exec(s.File, string(body)); err != nil {
			return fmt.Errorf("sqlitetrack.Apply: fork track: %w", err)
		}
		if err := upsert(ctx, conn, forktrack.Key(s.Number), forktrack.RecordApplied); err != nil {
			return fmt.Errorf("sqlitetrack.Apply: record %s: %w", s.File, err)
		}
	}
	return nil
}

func scan(rows *sql.Rows) (map[string]string, error) {
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		kv[k] = v
	}
	return kv, rows.Err()
}

func upsert(ctx context.Context, conn *sql.Conn, key, value string) error {
	_, err := conn.ExecContext(ctx,
		`INSERT INTO schema_meta(key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// count runs a single-row COUNT query through q.
func count(ctx context.Context, q Queryer, query string, args ...any) (int, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
	}
	return n, rows.Err()
}
