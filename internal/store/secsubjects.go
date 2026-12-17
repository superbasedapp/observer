//go:build !sbo_omit_security

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// secsubjects.go is the one owner of sec_subjects (agent migration 273,
// security gap closure plan lane T0): the name, kind and settings of each
// thing a finding is about that is not a repository (an image, a host, a
// cloud account, a domain). NODE-LOCAL: the table is in the privacy
// sentinel, and a subject's label reaches the organization only through
// the security wire's finding reads (secorgrows_reads.go), stripped unless
// raw content ships.

// SecSubject is one sec_subjects row.
type SecSubject struct {
	RootHash   string
	Kind       string
	ID         string
	Label      string
	Settings   map[string]string
	ProofState string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	LastRunAt  time.Time
}

// UpsertSecSubject records a subject: its kind, id, label and settings,
// and lastRun as its newest run (a zero lastRun keeps the stored one). A
// row of the same hash is updated; created_at is kept.
func (s *Store) UpsertSecSubject(ctx context.Context, sub SecSubject, lastRun, now time.Time) error {
	if sub.RootHash == "" || sub.Kind == "" || sub.ID == "" {
		return errors.New("store.UpsertSecSubject: empty hash, kind or id")
	}
	settings := ""
	if len(sub.Settings) > 0 {
		b, err := json.Marshal(sub.Settings)
		if err != nil {
			return fmt.Errorf("store.UpsertSecSubject: %w", err)
		}
		settings = string(b)
	}
	ts := now.UTC().Format(secTime)
	run := ""
	if !lastRun.IsZero() {
		run = lastRun.UTC().Format(secTime)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sec_subjects
		(root_hash, kind, subject_id, label, settings_json, proof_state, created_at, updated_at, last_run_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(root_hash) DO UPDATE SET kind = excluded.kind, subject_id = excluded.subject_id,
		  label = excluded.label, settings_json = excluded.settings_json, updated_at = excluded.updated_at,
		  last_run_at = CASE WHEN excluded.last_run_at <> '' THEN excluded.last_run_at ELSE sec_subjects.last_run_at END`,
		sub.RootHash, sub.Kind, sub.ID, sub.Label, settings, sub.ProofState, ts, ts, run)
	if err != nil {
		return fmt.Errorf("store.UpsertSecSubject: %w", err)
	}
	return nil
}

// SecSubjects returns the subjects of the given kinds (every kind when
// none), newest run first.
func (s *Store) SecSubjects(ctx context.Context, kinds []string) ([]SecSubject, error) {
	where, args := "", []any(nil)
	if k := secFilterList(kinds); len(k) > 0 {
		ph, a := secPlaceholders(k)
		where, args = " WHERE kind IN ("+ph+")", a
	}
	//nolint:gosec // G202: the WHERE clause is a placeholder list; every value is bound.
	rows, err := s.db.QueryContext(ctx, `SELECT root_hash, kind, subject_id, label, settings_json, proof_state,
		created_at, updated_at, last_run_at FROM sec_subjects`+where+` ORDER BY last_run_at DESC, root_hash`, args...)
	if err != nil {
		return nil, fmt.Errorf("store.SecSubjects: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SecSubject
	for rows.Next() {
		var r SecSubject
		var settings, created, updated, last string
		if err := rows.Scan(&r.RootHash, &r.Kind, &r.ID, &r.Label, &settings, &r.ProofState, &created, &updated, &last); err != nil {
			return nil, fmt.Errorf("store.SecSubjects: %w", err)
		}
		secJSONTolerant(settings, &r.Settings)
		r.CreatedAt, _ = time.Parse(secTime, created)
		r.UpdatedAt, _ = time.Parse(secTime, updated)
		r.LastRunAt, _ = time.Parse(secTime, last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SecSubject returns the subject of one hash.
func (s *Store) SecSubject(ctx context.Context, rootHash string) (SecSubject, bool, error) {
	var r SecSubject
	var settings, created, updated, last string
	err := s.db.QueryRowContext(ctx, `SELECT root_hash, kind, subject_id, label, settings_json, proof_state,
		created_at, updated_at, last_run_at FROM sec_subjects WHERE root_hash = ?`, rootHash).
		Scan(&r.RootHash, &r.Kind, &r.ID, &r.Label, &settings, &r.ProofState, &created, &updated, &last)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return r, false, nil
	case err != nil:
		return r, false, fmt.Errorf("store.SecSubject: %w", err)
	}
	secJSONTolerant(settings, &r.Settings)
	r.CreatedAt, _ = time.Parse(secTime, created)
	r.UpdatedAt, _ = time.Parse(secTime, updated)
	r.LastRunAt, _ = time.Parse(secTime, last)
	return r, true, nil
}

// secJSONTolerant decodes a stored JSON column, leaving dst unchanged when
// it is empty or does not decode (node-local data, read tolerantly).
func secJSONTolerant(raw string, dst any) {
	if raw == "" {
		return
	}
	_ = json.Unmarshal([]byte(raw), dst)
}
