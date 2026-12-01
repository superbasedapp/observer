package hostclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/hostapi"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// AssistantStore keeps each host's setup assistant report and its probe of
// the staged provider and model (*store.Store, bound to sbci_worker;
// assistant_host_reports, cloud 0162).
type AssistantStore interface {
	RecordAssistantHostReport(ctx context.Context, r store.AssistantHostReport) error
	RecordAssistantHostProbe(ctx context.Context, hostID string, p pc.AssistantProbeResponse, at time.Time) error
	StagedAssistantPair(ctx context.Context) (provider, model string, ok bool, err error)
	// ForgetAssistantHosts deletes the report of every host not in keep
	// that no pass has refreshed since before.
	ForgetAssistantHosts(ctx context.Context, keep []string, before time.Time) (int, error)
}

// HostLister lists every host id (*StaticDirectory is one). The assistant
// pull asks every listed host, whether or not an org is placed there: the
// assistant row of the envelope is platform-wide.
type HostLister interface {
	HostIDs() []string
}

// AssistantStats counts one assistant pull.
type AssistantStats struct {
	Hosts, Reports, Unanswered, Probes int
}

// pullAssistant asks every host for its signed assistant report and, when
// staff staged a provider or a model, asks each host that answered to probe
// the pair it would run: the staged side, else the host's in-force one
// (review item 6; the host's sidecar asks the provider's model listing; no
// tokens). An unanswered ask is counted, not an error (a host that has not
// built the verb answers unavailable; the next pass asks again); a store
// failure is an error.
func (r *Reconciler) pullAssistant(ctx context.Context) (AssistantStats, error) {
	var st AssistantStats
	lister, ok := r.hosts.(HostLister)
	if !ok {
		return st, nil
	}
	start := r.now()
	listed := lister.HostIDs()
	provider, model, staged, err := r.assistant.StagedAssistantPair(ctx)
	if err != nil {
		return st, fmt.Errorf("hostclient.Reconciler.pullAssistant: %w", err)
	}
	var errs []error
	for _, hostID := range listed {
		if ctx.Err() != nil {
			break
		}
		h, ok := r.hosts.Host(hostID)
		if !ok {
			continue
		}
		st.Hosts++
		rep, ok := hostapi.ReadAssistant(r.tr.Send(ctx, h, hostapi.AssistantPull()))
		if !ok {
			st.Unanswered++
			continue
		}
		st.Reports++
		now := r.now()
		if err := r.assistant.RecordAssistantHostReport(ctx, store.AssistantHostReport{
			HostID: hostID, Report: rep.Report, Digest: rep.Digest, ReportedAt: now,
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		if !staged {
			continue
		}
		pp, pm := provider, model
		if pp == "" {
			pp = rep.Report.InForce.Provider
		}
		if pm == "" {
			pm = rep.Report.InForce.Model
		}
		req, err := hostapi.AssistantProbe(pp, pm)
		if err != nil {
			continue // a pair of the wrong shape is the staff API's refusal
		}
		p, ok := hostapi.ReadAssistantProbe(r.tr.Send(ctx, h, req), pp, pm)
		if !ok {
			continue
		}
		st.Probes++
		if err := r.assistant.RecordAssistantHostProbe(ctx, hostID, p, now); err != nil {
			errs = append(errs, err)
		}
	}
	// A host staff removed from the directory stops being named as stale:
	// its report is forgotten. Every listed host keeps its report, answered
	// or not (a silent one stays a problem until it is removed). Nothing
	// makes this reconciler the only worker (the dispatcher's lease expects
	// a second one, and a rollout runs two for a while), so one pass whose
	// directory lacks a host is not proof that staff removed it (round-3
	// review 4a): a report is forgotten only when its host is absent from
	// this pass and the one before it, and no worker has refreshed it since
	// that earlier pass began. A worker's first pass forgets nothing.
	if ctx.Err() == nil {
		r.assistantMu.Lock()
		prevIDs, prevAt := r.assistantPrevIDs, r.assistantPrevAt
		r.assistantPrevIDs, r.assistantPrevAt = listed, start
		r.assistantMu.Unlock()
		if !prevAt.IsZero() && len(listed) > 0 {
			keep := append(append([]string(nil), listed...), prevIDs...)
			if _, err := r.assistant.ForgetAssistantHosts(ctx, keep, prevAt); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return st, fmt.Errorf("hostclient.Reconciler.pullAssistant: %w", errors.Join(errs...))
	}
	return st, nil
}
