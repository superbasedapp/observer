//go:build !sbo_omit_security

package secsvc

import (
	"context"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// subject.go is the one seam a component that scans something other than
// a repository crosses (security gap closure plan, lane T0): it hands a
// secscan.Result for a secsubject.Subject to RecordSubjectRun, and nothing
// else. The subject's name is recorded in sec_subjects, the run through
// RecordRun (the one writer of findings), and the subject's older findings
// close only after a complete scan (secsubject.Complete): a partial run
// closes nothing. A repository's commit check never reads a subject's
// findings: they live under the subject key's hash, which no repository
// has.

// SubjectRunStore is the part of the findings store a subject run writes.
type SubjectRunStore interface {
	RunStore
	UpsertSecSubject(ctx context.Context, sub store.SecSubject, lastRun, now time.Time) error
	ListAllSecFindings(ctx context.Context, f store.SecFindingFilter) ([]secfinding.Finding, error)
	CloseSecFindingNotReproduced(ctx context.Context, id string, now time.Time) (bool, error)
	SecFindingEvidence(ctx context.Context, id string) (evidence, sessionID string, ok bool, err error)
}

// SubjectRun is what RecordSubjectRun did.
type SubjectRun struct {
	// RootHash is the subject key's hash (the findings' project_root_hash).
	RootHash string
	// New is how many findings were new, Closed how many older ones the
	// run closed (0 for a partial run).
	New    int
	Closed int
	// Complete: the run checked the whole subject.
	Complete bool
}

// PartOf names the part of a subject a finding belongs to, for a run that
// names the parts it checked in full (secscan.Coverage.Scanned).
type PartOf struct {
	// Of names a finding's part ("" for none): a cloud check's rule id, a
	// dependency finding's ecosystem (depscan.EcosystemOfFinding).
	Of func(secfinding.Finding) string
	// Evidence: Of reads the finding's redacted evidence, which the list of
	// open findings does not carry, so it is loaded first.
	Evidence bool
}

// RecordSubjectRun records one scan of a subject (file comment). The run is
// manual: a person starts every subject scan. A run that names the parts it
// checked in full passes how a finding's part is read (partOf); with none
// (the zero PartOf), the run closes only when it checked the whole subject.
func RecordSubjectRun(ctx context.Context, st SubjectRunStore, sub secsubject.Subject, res secscan.Result, started time.Time, took time.Duration, notify func(), partOf PartOf) (SubjectRun, error) {
	if err := sub.Validate(); err != nil {
		return SubjectRun{}, fmt.Errorf("secsvc.RecordSubjectRun: %w", err)
	}
	key := sub.Key()
	out := SubjectRun{RootHash: secposture.ProjectRootHash(key)}
	now := time.Now()
	if err := st.UpsertSecSubject(ctx, store.SecSubject{
		RootHash: out.RootHash, Kind: string(sub.Kind), ID: sub.ID,
		Label: secsubject.CleanLabel(sub.Kind, sub.Label), Settings: sub.Settings,
	}, started, now); err != nil {
		return out, err
	}
	t := secscan.Target{ProjectRoot: key, Scope: policy.FindingScopeManual}
	n, err := RecordRun(ctx, st, t, res, started, took, Gone{}, nil)
	out.New = n
	if err != nil {
		return out, err
	}
	out.Complete = secsubject.Complete(res.Coverage)
	// A run that names the parts it checked in full (a dependency run's
	// ecosystems, a cloud run's checks) closes within those parts only, the
	// image scan's pattern; any other run closes only when it checked the
	// whole subject.
	parts := partOf.Of != nil && secsubject.PartsComplete(res.Coverage)
	if parts || out.Complete {
		// Every open finding of the driver, in pages, so none past a page
		// is left open for good.
		open, err := st.ListAllSecFindings(ctx, store.SecFindingFilter{
			ProjectRootHash: out.RootHash, Status: policy.FindingStatusOpen,
			Drivers: []string{res.Engine.Name},
		})
		if err != nil {
			return out, err
		}
		stale := secsubject.Stale
		if parts {
			if partOf.Evidence {
				for i := range open {
					if ev, _, ok, err := st.SecFindingEvidence(ctx, open[i].ID); err == nil && ok {
						open[i].EvidenceRedacted = ev
					}
				}
			}
			stale = func(open []secfinding.Finding, driver string, reported []secfinding.Finding) []string {
				return secsubject.StaleIn(open, driver, reported, res.Coverage.Scanned, partOf.Of)
			}
		}
		for _, id := range stale(open, res.Engine.Name, res.Findings) {
			closed, err := st.CloseSecFindingNotReproduced(ctx, id, started)
			if err != nil {
				return out, err
			}
			if closed {
				out.Closed++
			}
		}
	}
	if notify != nil {
		notify()
	}
	return out, nil
}
