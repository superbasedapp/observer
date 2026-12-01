package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// assistant_host_reports (cloud 0162; staff model and harness control):
// per pooled host, the newest verified setup assistant report. The worker
// writes it once per reconciliation pass; the staff console reads it.

// AssistantHostReport is one host's newest verified report.
type AssistantHostReport struct {
	HostID     string
	Report     pc.AssistantReport
	Digest     string
	ReportedAt time.Time
	// Probe is the host's answer to the staged pair's probe (nil: none yet).
	Probe *AssistantProbeRecord
}

// RecordAssistantHostReport writes one host's report (worker). A report
// that breaks its contract is refused, never stored.
func (s *Store) RecordAssistantHostReport(ctx context.Context, r AssistantHostReport) error {
	if !hostIDRE.MatchString(r.HostID) || !digestRE.MatchString(r.Digest) || r.Report.Validate() != nil {
		return fmt.Errorf("cloudserver/store.RecordAssistantHostReport: %w", ErrIssueInvalid)
	}
	raw, err := json.Marshal(r.Report)
	if err != nil {
		return fmt.Errorf("cloudserver/store.RecordAssistantHostReport: %w", err)
	}
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO assistant_host_reports (host_id, report, report_digest, reported_at)
			 VALUES ($1, $2, $3, $4)
			 ON CONFLICT (host_id) DO UPDATE
			   SET report = EXCLUDED.report, report_digest = EXCLUDED.report_digest,
			       reported_at = EXCLUDED.reported_at
			 WHERE assistant_host_reports.reported_at <= EXCLUDED.reported_at`,
			r.HostID, raw, r.Digest, nowOr(r.ReportedAt).UTC())
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.RecordAssistantHostReport: %w", err)
	}
	return nil
}

// ForgetAssistantHosts deletes the report of every host not in keep that
// was last reported before before (worker): a host staff removed from the
// host directory stops being named as stale, and a report another worker
// refreshed since then is never taken away. An empty keep or a zero before
// forgets nothing, so a directory read as empty is never taken as every
// host removed. It returns how many it forgot.
func (s *Store) ForgetAssistantHosts(ctx context.Context, keep []string, before time.Time) (int, error) {
	if len(keep) == 0 || before.IsZero() {
		return 0, nil
	}
	var n int64
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM assistant_host_reports WHERE NOT (host_id = ANY($1)) AND reported_at < $2`, keep, before.UTC())
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cloudserver/store.ForgetAssistantHosts: %w", err)
	}
	return int(n), nil
}

// StaffAssistantHostReports reads every host's newest report as staff,
// ordered by host id.
func (s *Store) StaffAssistantHostReports(ctx context.Context) ([]AssistantHostReport, error) {
	out := []AssistantHostReport{}
	err := s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT host_id, report, report_digest, reported_at,
			        probe_provider, probe_model, probe_served, coalesce(probe_reason, ''), probed_at
			   FROM assistant_host_reports ORDER BY host_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AssistantHostReport
			var raw []byte
			var pProvider, pModel *string
			var pServed *bool
			var pReason string
			var pAt *time.Time
			if err := rows.Scan(&r.HostID, &raw, &r.Digest, &r.ReportedAt, &pProvider, &pModel, &pServed, &pReason, &pAt); err != nil {
				return err
			}
			if pProvider != nil && pModel != nil && pServed != nil && pAt != nil {
				r.Probe = &AssistantProbeRecord{Provider: *pProvider, Model: *pModel, Served: *pServed, Reason: pc.AssistantReason(pReason), At: *pAt}
			}
			if err := json.Unmarshal(raw, &r.Report); err != nil {
				return fmt.Errorf("host %s: %w", r.HostID, err)
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("cloudserver/store.StaffAssistantHostReports: %w", err)
	}
	return out, nil
}

// AssistantProbeRecord is one host's answer to the staged pair's probe.
type AssistantProbeRecord struct {
	Provider string
	Model    string
	Served   bool
	Reason   pc.AssistantReason
	At       time.Time
}

// RecordAssistantHostProbe writes one host's probe of the staged pair
// (worker). The host's report row must exist (the pass writes it first).
func (s *Store) RecordAssistantHostProbe(ctx context.Context, hostID string, p pc.AssistantProbeResponse, at time.Time) error {
	if !hostIDRE.MatchString(hostID) || p.Validate() != nil {
		return fmt.Errorf("cloudserver/store.RecordAssistantHostProbe: %w", ErrIssueInvalid)
	}
	err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`UPDATE assistant_host_reports
			    SET probe_provider = $2, probe_model = $3, probe_served = $4, probe_reason = NULLIF($5, ''), probed_at = $6
			  WHERE host_id = $1`,
			hostID, p.Provider, p.Model, p.Served, string(p.Reason), nowOr(at).UTC())
		return err
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.RecordAssistantHostProbe: %w", err)
	}
	return nil
}

// StagedAssistantPair is the provider and model the staged assistant input
// names (worker; the policy availability_inputs_worker_read, cloud 0070).
// ok is false when the input names neither; a side it does not name is ""
// (each host then probes its own in-force one, review item 6).
func (s *Store) StagedAssistantPair(ctx context.Context) (provider, model string, ok bool, err error) {
	err = s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var raw []byte
		qerr := tx.QueryRow(ctx,
			`SELECT value FROM availability_inputs WHERE section = 'assistant' AND key = 'platform'`).Scan(&raw)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return qerr
		}
		var v struct {
			Provider *string `json:"provider"`
			Model    *string `json:"model"`
		}
		if jerr := json.Unmarshal(raw, &v); jerr != nil || (v.Provider == nil && v.Model == nil) {
			return nil
		}
		if v.Provider != nil {
			provider = *v.Provider
		}
		if v.Model != nil {
			model = *v.Model
		}
		ok = true
		return nil
	})
	if err != nil {
		return "", "", false, fmt.Errorf("cloudserver/store.StagedAssistantPair: %w", err)
	}
	return provider, model, ok, nil
}
