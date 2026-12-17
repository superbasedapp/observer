//go:build !sbo_omit_security

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// secsecretchecks.go is the one owner of sec_secret_checks (agent migration
// 279, security gap closure plan lane S9; component security.secret-check):
// the last answer of "does this leaked secret still work" per secret
// finding. NODE-LOCAL (privacy sentinel). Never the value: only the issuer
// asked, the verdict, why and when.

// SecSecretCheck is one sec_secret_checks row.
type SecSecretCheck struct {
	FindingID string
	RootHash  string
	Issuer    string
	Verdict   string
	Reason    string
	Surface   string
	CheckedAt time.Time
}

// secSecretChecksVerdicts are the verdicts the table accepts.
var secSecretChecksVerdicts = map[string]bool{"works": true, "refused": true, "unknown": true}

// secLiveFirst is the leading ORDER BY key of the findings list: a secret
// its issuer said still works comes first, whatever else the order is.
const secLiveFirst = "CASE WHEN id IN (SELECT finding_id FROM sec_secret_checks WHERE verdict = 'works') THEN 0 ELSE 1 END, "

// RecordSecSecretCheck records a finding's latest answer, replacing the one
// before.
func (s *Store) RecordSecSecretCheck(ctx context.Context, c SecSecretCheck) error {
	if c.FindingID == "" || c.Issuer == "" || !secSecretChecksVerdicts[c.Verdict] || c.CheckedAt.IsZero() {
		return errors.New("store.RecordSecSecretCheck: a finding, an issuer, a known verdict and a time are required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sec_secret_checks
		(finding_id, project_root_hash, issuer, verdict, reason, checked_at, surface)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(finding_id) DO UPDATE SET project_root_hash = excluded.project_root_hash, issuer = excluded.issuer,
		  verdict = excluded.verdict, reason = excluded.reason, checked_at = excluded.checked_at, surface = excluded.surface`,
		c.FindingID, c.RootHash, c.Issuer, c.Verdict, c.Reason, c.CheckedAt.UTC().Format(secTime), c.Surface)
	if err != nil {
		return fmt.Errorf("store.RecordSecSecretCheck: %w", err)
	}
	return nil
}

// SecSecretChecksFor returns the latest answer of each of the findings that
// has one.
func (s *Store) SecSecretChecksFor(ctx context.Context, findingIDs []string) (map[string]SecSecretCheck, error) {
	out := map[string]SecSecretCheck{}
	for start := 0; start < len(findingIDs); start += 500 {
		end := min(start+500, len(findingIDs))
		chunk := findingIDs[start:end]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		//nolint:gosec // G202: only ? placeholders are joined; every value is a bound parameter.
		rows, err := s.db.QueryContext(ctx, `SELECT finding_id, project_root_hash, issuer, verdict, reason, checked_at, surface
			FROM sec_secret_checks WHERE finding_id IN (`+strings.Repeat("?,", len(chunk)-1)+`?)`, args...)
		if err != nil {
			return nil, fmt.Errorf("store.SecSecretChecksFor: %w", err)
		}
		for rows.Next() {
			var c SecSecretCheck
			var at string
			if err := rows.Scan(&c.FindingID, &c.RootHash, &c.Issuer, &c.Verdict, &c.Reason, &at, &c.Surface); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("store.SecSecretChecksFor: %w", err)
			}
			c.CheckedAt, _ = time.Parse(secTime, at)
			out[c.FindingID] = c
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("store.SecSecretChecksFor: %w", err)
		}
	}
	return out, nil
}

// SecSecretCheck returns one finding's latest answer.
func (s *Store) SecSecretCheck(ctx context.Context, findingID string) (SecSecretCheck, bool, error) {
	m, err := s.SecSecretChecksFor(ctx, []string{findingID})
	if err != nil {
		return SecSecretCheck{}, false, err
	}
	c, ok := m[findingID]
	return c, ok, nil
}
