package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/availcompose"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	pa "github.com/marmutapp/superbased-observer/internal/platformassistant"
	"github.com/marmutapp/superbased-observer/internal/platformassistant/paprice"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
	"github.com/marmutapp/superbased-observer/internal/providerfacts"
)

// staffassistant.go is the staff console's setup assistant control (staff
// model and harness control,
// docs/plans/assistant-staff-model-harness-control-2026-11-30.md): one BFF
// read serving the provider presets, the harness menu, the price list and
// every pooled host's newest verified report, so webcloud keeps no copy of
// any of them; and the two host checks (operator rulings Q3 and Q4) on the
// assistant input's save and on the issue. No key and no host address ever
// passes through here: the reports carry ids and closed reasons only.

// staffAssistantStore is the store seam of the host reports (cloud 0162).
// A store that does not implement it answers the read not_available, and a
// changed assistant choice is never issued without it.
type staffAssistantStore interface {
	StaffAssistantHostReports(ctx context.Context) ([]store.AssistantHostReport, error)
}

func (s *Server) hasStaffAssistantStore() bool {
	_, ok := s.staff.db.(staffAssistantStore)
	return ok
}

// assistantHosts reads every host's newest report (ok false when the store
// has no reports seam).
func (s *Server) assistantHosts(ctx context.Context) ([]availcompose.AssistantHost, bool, error) {
	as, ok := s.staff.db.(staffAssistantStore)
	if !ok {
		return nil, false, nil
	}
	rows, err := as.StaffAssistantHostReports(ctx)
	if err != nil {
		return nil, true, err
	}
	out := make([]availcompose.AssistantHost, 0, len(rows))
	for _, r := range rows {
		h := availcompose.AssistantHost{HostID: r.HostID, Report: r.Report, ReportedAt: r.ReportedAt}
		if p := r.Probe; p != nil {
			h.Probe = &availcompose.AssistantProbe{Provider: p.Provider, Model: p.Model, Served: p.Served, Reason: p.Reason, At: p.At}
		}
		out = append(out, h)
	}
	return out, true, nil
}

// errNoHostReports is the words when the console cannot read the hosts.
const errNoHostReports = "this staff console cannot read the hosts' assistant reports, so a new assistant choice cannot be checked"

// assistantSaveProblems is Q4 on the assistant input's save: the choice must
// be usable on every host with a fresh report.
func (s *Server) assistantSaveProblems(ctx context.Context, value []byte) ([]string, error) {
	row, err := availcompose.AssistantRow(value)
	if err != nil {
		return nil, nil // the composer's own check words it
	}
	hosts, ok, err := s.assistantHosts(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		if availcompose.AssistantChoiceChanged(nil, row) {
			return []string{errNoHostReports}, nil
		}
		return nil, nil
	}
	return availcompose.AssistantHostProblems(row, hosts, s.now()), nil
}

// assistantIssueProblems is Q3 and Q4 at issue: only when the composed
// assistant row asks the hosts to run something the issued envelope does
// not, every fresh host must be able to serve it and must have confirmed by
// its probe that the provider serves the model.
func (s *Server) assistantIssueProblems(ctx context.Context, prev, next *pc.AvailabilityBody) ([]string, error) {
	if next == nil || next.Assistant == nil {
		return nil, nil
	}
	var before *pc.AssistantAvailability
	if prev != nil {
		before = prev.Assistant
	}
	if !availcompose.AssistantChoiceChanged(before, next.Assistant) {
		return nil, nil
	}
	hosts, ok, err := s.assistantHosts(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []string{errNoHostReports}, nil
	}
	now := s.now()
	out := availcompose.AssistantHostProblems(next.Assistant, hosts, now)
	return append(out, availcompose.AssistantProbeProblems(next.Assistant, hosts, now)...), nil
}

// staffAssistantProvider is one provider preset with its per-host count.
type staffAssistantProvider struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Label       string            `json:"label"`
	BaseURL     string            `json:"base_url"`
	UsableHosts int               `json:"usable_hosts"`
	Reasons     map[string]string `json:"reasons"` // host id -> why not, in words
	// Warning is shown when staff choose the provider; it never blocks a
	// save (providerDisclosureWarning).
	Warning string `json:"warning,omitempty"`
}

// providerDisclosureWarning is the staff console's warning on a provider
// other than Anthropic (operator ruling 2026-12-01): the member-facing
// disclosure names that provider's company and location
// (providerfacts.ProviderDisclosures, the table the org server's
// disclosure reads), and staff should check they are
// right. Anthropic, the default, carries none.
func providerDisclosureWarning(id string) string {
	if id == "anthropic" {
		return ""
	}
	if d, ok := providerfacts.ProviderDisclosureFor(id); ok {
		return "The member-facing disclosure names " + d.Name + " (" + d.Service + "), based in " + d.Location +
			", as the company that reads members' questions. Check these details are right."
	}
	return "The member-facing disclosure does not name this provider, so members cannot accept it and the assistant stays off for them."
}

// staffAssistantHarness is one harness of the menu with its per-host count.
type staffAssistantHarness struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	UsableHosts   int      `json:"usable_hosts"`
	ProviderKinds []string `json:"provider_kinds"`
	Efforts       []string `json:"efforts"`
	// Providers are the presets it calls on the platform key, over the
	// fresh hosts that serve it (empty: no host reported a list).
	Providers []string          `json:"providers"`
	Reasons   map[string]string `json:"reasons"`
	// Warning is the console's warning when staff choose this harness
	// (pa.PlatformHarness.Warning; never blocks a save).
	Warning string `json:"warning,omitempty"`
}

// staffAssistantHost is one host's report as the console shows it.
type staffAssistantHost struct {
	HostID       string                      `json:"host_id"`
	ReportedAt   time.Time                   `json:"reported_at"`
	Fresh        bool                        `json:"fresh"`
	Digest       string                      `json:"digest"`
	Report       pc.AssistantReport          `json:"report"`
	InForceWords string                      `json:"in_force_words,omitempty"`
	Probe        *store.AssistantProbeRecord `json:"probe"`
	ProbeWords   string                      `json:"probe_words,omitempty"`
}

// staffAssistantView is GET /staff/api/assistant.
type staffAssistantView struct {
	Providers          []staffAssistantProvider      `json:"providers"`
	Harnesses          []staffAssistantHarness       `json:"harnesses"`
	Efforts            []string                      `json:"efforts"`
	Models             []availcompose.AssistantModel `json:"models"`
	Hosts              []staffAssistantHost          `json:"hosts"`
	FreshHosts         int                           `json:"fresh_hosts"`
	FreshWindowSeconds int                           `json:"fresh_window_seconds"`
	PricingFeedVersion int64                         `json:"pricing_feed_version"`
	// Staged is the stored assistant input's choice (nil: none staged).
	Staged *pc.AssistantAvailability `json:"staged"`
	// StagedProblems is what refuses the staged choice now, in words.
	StagedProblems []string `json:"staged_problems"`
}

// stagedAssistant reads the stored assistant input (nil when none, or when
// it no longer decodes).
func (s *Server) stagedAssistant(ctx context.Context) (*pc.AssistantAvailability, error) {
	rows, err := s.staff.db.ListAvailabilityInputs(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Section == availcompose.SectionAssistant && r.Key == availcompose.PlatformKey {
			row, derr := availcompose.AssistantRow(r.Value)
			if derr != nil {
				return nil, nil
			}
			return row, nil
		}
	}
	return nil, nil
}

func (s *Server) handleStaffAssistant(w http.ResponseWriter, r *http.Request) {
	hosts, ok, err := s.assistantHosts(r.Context())
	if !ok {
		writeErr(w, http.StatusNotImplemented, "not_available", "this staff console store cannot read the hosts' assistant reports")
		return
	}
	if err != nil {
		s.log.Error("cloudserver/api: staff assistant hosts", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the hosts' assistant reports")
		return
	}
	staged, err := s.stagedAssistant(r.Context())
	if err != nil {
		s.log.Error("cloudserver/api: staff assistant staged", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the availability inputs")
		return
	}
	writeJSON(w, http.StatusOK, buildAssistantView(hosts, staged, s.now()))
}

// buildAssistantView assembles the read: the menus marked by every fresh
// host's report, and the staged choice's problems.
func buildAssistantView(hosts []availcompose.AssistantHost, staged *pc.AssistantAvailability, now time.Time) staffAssistantView {
	v := staffAssistantView{
		Efforts: pa.KnownEfforts(), Models: availcompose.AssistantModels(staged),
		FreshWindowSeconds: int(availcompose.AssistantReportFresh / time.Second),
		PricingFeedVersion: paprice.FeedVersion(), Staged: staged,
		Hosts: []staffAssistantHost{}, StagedProblems: []string{},
	}
	fresh := []availcompose.AssistantHost{}
	for _, h := range hosts {
		row := staffAssistantHost{HostID: h.HostID, ReportedAt: h.ReportedAt, Fresh: h.Fresh(now), Report: h.Report}
		if !h.Report.InForceUsable && h.Report.InForceReason != "" {
			row.InForceWords = pa.Words(h.Report.InForceReason)
		}
		if p := h.Probe; p != nil {
			row.Probe = &store.AssistantProbeRecord{Provider: p.Provider, Model: p.Model, Served: p.Served, Reason: p.Reason, At: p.At}
			if !p.Served {
				row.ProbeWords = pa.Words(p.Reason)
			}
		}
		v.Hosts = append(v.Hosts, row)
		if row.Fresh {
			fresh = append(fresh, h)
		}
	}
	v.FreshHosts = len(fresh)
	for _, p := range pa.PlatformProviders() {
		sp := staffAssistantProvider{ID: p.ID, Kind: p.Kind, Label: p.Label, BaseURL: p.BaseURL, Reasons: map[string]string{}, Warning: providerDisclosureWarning(p.ID)}
		for _, h := range fresh {
			st, found := hostProvider(h.Report, p.ID)
			switch {
			case found && st.Usable:
				sp.UsableHosts++
			case found:
				sp.Reasons[h.HostID] = pa.Words(st.Reason)
			default:
				sp.Reasons[h.HostID] = "this host's build does not list the provider"
			}
		}
		v.Providers = append(v.Providers, sp)
	}
	for _, m := range pa.PlatformHarnesses() {
		sh := staffAssistantHarness{ID: m.ID, Label: m.Label, Warning: m.Warning, Reasons: map[string]string{}, ProviderKinds: []string{}, Efforts: []string{}, Providers: []string{}}
		for _, h := range fresh {
			st, found := hostHarness(h.Report, m.ID)
			switch {
			case found && st.Usable:
				sh.UsableHosts++
				sh.ProviderKinds = union(sh.ProviderKinds, st.ProviderKinds)
				sh.Efforts = union(sh.Efforts, st.Efforts)
				sh.Providers = union(sh.Providers, st.Providers)
			case found:
				sh.Reasons[h.HostID] = pa.Words(st.Reason)
			default:
				sh.Reasons[h.HostID] = pa.Words(pc.ReasonNotServed)
			}
		}
		v.Harnesses = append(v.Harnesses, sh)
	}
	if staged != nil {
		v.StagedProblems = append(v.StagedProblems, availcompose.AssistantHostProblems(staged, hosts, now)...)
		v.StagedProblems = append(v.StagedProblems, availcompose.AssistantProbeProblems(staged, hosts, now)...)
	}
	return v
}

func hostProvider(r pc.AssistantReport, id string) (pc.AssistantProviderStatus, bool) {
	for _, p := range r.Providers {
		if p.ID == id {
			return p, true
		}
	}
	return pc.AssistantProviderStatus{}, false
}

func hostHarness(r pc.AssistantReport, id string) (pc.AssistantHarnessStatus, bool) {
	for _, h := range r.Harnesses {
		if h.ID == id {
			return h, true
		}
	}
	return pc.AssistantHarnessStatus{}, false
}

// union appends to a the members of b it lacks, keeping a's order.
func union(a, b []string) []string {
	for _, x := range b {
		found := false
		for _, y := range a {
			if strings.EqualFold(x, y) {
				found = true
				break
			}
		}
		if !found {
			a = append(a, x)
		}
	}
	return a
}
