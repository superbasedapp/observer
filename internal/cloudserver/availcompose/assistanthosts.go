package availcompose

import (
	"fmt"
	"slices"
	"time"

	pa "github.com/marmutapp/superbased-observer/internal/platformassistant"
	"github.com/marmutapp/superbased-observer/internal/platformassistant/paprice"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// assistanthosts.go is the staff console's host-side check of the setup
// assistant's choice (staff model and harness control,
// docs/plans/assistant-staff-model-harness-control-2026-11-30.md, operator
// rulings Q3 and Q4): a choice must be usable on every pooled host with a
// fresh report, and a provider and model pair must be confirmed served by
// every such host's probe before it is issued. Pure: the API reads the
// reports from the store and passes them in.

// AssistantReportFresh is how old a host's report may be and still count.
// The worker asks every host once per reconciliation pass (hourly by
// default), so three passes.
const AssistantReportFresh = 3 * time.Hour

// AssistantHost is one pooled host's newest verified report and its probe
// of the staged pair.
type AssistantHost struct {
	HostID     string
	Report     pc.AssistantReport
	ReportedAt time.Time
	// Probe is the host's answer for the staged pair (nil: none yet).
	Probe *AssistantProbe
}

// AssistantProbe is one host's answer to the staged pair's probe.
type AssistantProbe struct {
	Provider string
	Model    string
	Served   bool
	Reason   pc.AssistantReason
	At       time.Time
}

// Fresh reports whether the host's report counts at now.
func (h AssistantHost) Fresh(now time.Time) bool {
	return !h.ReportedAt.IsZero() && now.Sub(h.ReportedAt) <= AssistantReportFresh
}

// AssistantRow decodes the assistant input's value into the envelope row
// (the composer's own decoding, strict).
func AssistantRow(value []byte) (*pc.AssistantAvailability, error) {
	var v assistantValue
	if err := decodeStrict(value, &v); err != nil {
		return nil, err
	}
	return &pc.AssistantAvailability{
		Enabled: v.Enabled, Effort: v.Effort, DefaultAgent: v.DefaultAgent, Harness: v.Harness,
		Provider: v.Provider, Model: v.Model,
		QuestionsPerMonth: v.QuestionsPerMonth, OrgDailyUSD: v.OrgDailyUSD, GlobalDailyUSD: v.GlobalDailyUSD,
		TurnsInFlight: v.TurnsInFlight, MaxOutputTokens: v.MaxOutputTokens, MaxRounds: v.MaxRounds,
	}, nil
}

// namesChoice reports whether the row names something a host runs: a
// provider, model, harness or effort.
func namesChoice(a *pc.AssistantAvailability) bool {
	return a.Provider != nil || a.Model != nil || harnessOf(a) != "" || a.Effort != nil
}

// switchedOff reports whether the row turns the assistant off: the kill
// switch is always allowed, whatever the hosts report.
func switchedOff(a *pc.AssistantAvailability) bool {
	return a == nil || (a.Enabled != nil && !*a.Enabled)
}

// AssistantChoiceChanged reports whether next asks a host to run something
// prev did not: another provider, model, harness or effort, or switching
// the assistant on. Only such a change needs the hosts' checks at issue, so
// an unrelated issue is never held by the assistant.
func AssistantChoiceChanged(prev, next *pc.AssistantAvailability) bool {
	if switchedOff(next) {
		return false
	}
	if prev == nil {
		return true
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return harnessOf(prev) != harnessOf(next) || str(prev.Provider) != str(next.Provider) ||
		str(prev.Model) != str(next.Model) || str(prev.Effort) != str(next.Effort) || switchedOff(prev)
}

// hostRule is one row of the per-host choice table, walked top down: a
// failing row is the host's one problem.
type hostRule struct {
	// applies is false when the row does not name what the rule checks.
	applies func(a *pc.AssistantAvailability) bool
	// fails returns the reason the host cannot serve the row.
	fails func(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason
}

func providerOn(r pc.AssistantReport, id string) (pc.AssistantProviderStatus, bool) {
	for _, p := range r.Providers {
		if p.ID == id {
			return p, true
		}
	}
	return pc.AssistantProviderStatus{}, false
}

func harnessOn(r pc.AssistantReport, id string) (pc.AssistantHarnessStatus, bool) {
	for _, h := range r.Harnesses {
		if h.ID == id {
			return h, true
		}
	}
	return pc.AssistantHarnessStatus{}, false
}

// hostRules is THE per-host table: the provider, the harness, the pair's
// wire kind, the effort.
var hostRules = []hostRule{
	{
		applies: func(a *pc.AssistantAvailability) bool { return a.Provider != nil },
		fails: func(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason {
			p, ok := providerOn(r, *a.Provider)
			switch {
			case !ok:
				return pc.ReasonNotPlatformEligible
			case !p.Usable:
				return p.Reason
			}
			return ""
		},
	},
	{
		applies: func(a *pc.AssistantAvailability) bool { return harnessOf(a) != "" },
		fails: func(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason {
			h, ok := harnessOn(r, harnessOf(a))
			switch {
			case !ok:
				return pc.ReasonNotServed
			case !h.Usable:
				return h.Reason
			}
			return ""
		},
	},
	{
		// The pair: a row naming either side is checked against the other
		// side as the host would run it (the row's, else the host's in-force
		// one), so a harness switch alone cannot land on a provider the
		// harness cannot call. The harness's provider list decides when the
		// gateway reports one (codex answers only Responses-API presets),
		// else its wire kinds.
		applies: func(a *pc.AssistantAvailability) bool { return a.Provider != nil || harnessOf(a) != "" },
		fails: func(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason {
			pid, hid := providerFor(a, r), harnessFor(a, r)
			if pid == "" || hid == "" {
				return ""
			}
			p, _ := providerOn(r, pid)
			h, _ := harnessOn(r, hid)
			if len(h.Providers) > 0 && !slices.Contains(h.Providers, pid) {
				return pc.ReasonWireMismatch
			}
			if len(h.ProviderKinds) > 0 && !slices.Contains(h.ProviderKinds, p.Kind) {
				return pc.ReasonWireMismatch
			}
			return ""
		},
	},
	{
		// The effort against the harness as the host would run it (codex
		// takes no "max").
		applies: func(a *pc.AssistantAvailability) bool { return a.Effort != nil },
		fails: func(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason {
			h, _ := harnessOn(r, harnessFor(a, r))
			if len(h.Efforts) > 0 && !slices.Contains(h.Efforts, *a.Effort) {
				return pc.ReasonEffortUnsupported
			}
			return ""
		},
	},
}

// providerFor is the provider a host runs under the row: the row's, else
// the host's in-force one.
func providerFor(a *pc.AssistantAvailability, r pc.AssistantReport) string {
	if a.Provider != nil {
		return *a.Provider
	}
	return r.InForce.Provider
}

// modelFor is the model a host runs under the row: the row's, else the
// host's in-force one.
func modelFor(a *pc.AssistantAvailability, r pc.AssistantReport) string {
	if a.Model != nil {
		return *a.Model
	}
	return r.InForce.Model
}

// harnessFor is the harness a host runs under the row: the row's, else the
// host's in-force one.
func harnessFor(a *pc.AssistantAvailability, r pc.AssistantReport) string {
	if h := harnessOf(a); h != "" {
		return h
	}
	return r.InForce.Harness
}

// hostProblem is one host's problem with the row, or "".
func hostProblem(a *pc.AssistantAvailability, r pc.AssistantReport) pc.AssistantReason {
	for _, rule := range hostRules {
		if !rule.applies(a) {
			continue
		}
		if reason := rule.fails(a, r); reason != "" {
			return reason
		}
	}
	return ""
}

// counted are the hosts whose reports bind a choice: fresh, and with the
// assistant on in their config (the envelope never switches on an assistant
// a host's config left off, so that host runs nothing whatever is chosen).
func counted(hosts []AssistantHost, now time.Time) []AssistantHost {
	var out []AssistantHost
	for _, h := range hosts {
		if h.Fresh(now) && h.Report.ConfigEnabled {
			out = append(out, h)
		}
	}
	return out
}

// AssistantHostProblems is Q4: every host with a fresh report whose config
// runs the assistant must be able to serve the row's provider, model,
// harness and effort, so no host silently goes unavailable. A row naming
// any of them is refused when no host counts at all, and a host whose last
// report ran the assistant but is now stale is a problem of its own,
// however long it has been silent: it cannot say whether it can run the
// choice, and a host back from an outage would otherwise fail it (review
// item 7, fix-verification 3). Only removing the host from the host
// directory ends that: the worker then forgets its report. A row that
// switches the assistant off is never refused. Each problem names its host
// and says why in plain words.
func AssistantHostProblems(a *pc.AssistantAvailability, hosts []AssistantHost, now time.Time) []string {
	if switchedOff(a) {
		return nil
	}
	live := counted(hosts, now)
	var out []string
	if namesChoice(a) {
		if len(live) == 0 {
			out = append(out, fmt.Sprintf("no host running the assistant has reported in the last %s, so no host has confirmed it can run this choice",
				AssistantReportFresh))
		}
		for _, h := range hosts {
			if !h.Fresh(now) && h.Report.ConfigEnabled {
				out = append(out, fmt.Sprintf("host %s has not reported in the last %s, so it cannot confirm it can run this choice (if the host is gone, remove it from the host directory; the next reconciliation pass then forgets it)",
					h.HostID, AssistantReportFresh))
			}
		}
	}
	for _, h := range live {
		if reason := hostProblem(a, h.Report); reason != "" {
			out = append(out, fmt.Sprintf("host %s cannot run this choice: %s", h.HostID, pa.Words(reason)))
		}
	}
	return out
}

// AssistantProbeProblems is Q3: before a row naming a provider or a model is
// issued, every host with a fresh report whose config runs the assistant
// must have confirmed, by its probe, that the provider serves the model, for
// the pair that host would run (the row's side, else the host's in-force
// one: review item 6, so a model change alone cannot land on a provider
// that does not serve it). With no such host the pair cannot be confirmed
// at all, which refuses too.
func AssistantProbeProblems(a *pc.AssistantAvailability, hosts []AssistantHost, now time.Time) []string {
	if switchedOff(a) || (a.Provider == nil && a.Model == nil) {
		return nil
	}
	live := counted(hosts, now)
	if len(live) == 0 {
		return []string{fmt.Sprintf("no host running the assistant has reported in the last %s, so no host has confirmed that the provider serves the model",
			AssistantReportFresh)}
	}
	var out []string
	for _, h := range live {
		provider, model := providerFor(a, h.Report), modelFor(a, h.Report)
		if provider == "" || model == "" {
			out = append(out, fmt.Sprintf("host %s does not report the provider and model it runs, so it cannot confirm the pair", h.HostID))
			continue
		}
		p := h.Probe
		switch {
		case p == nil || p.Provider != provider || p.Model != model:
			out = append(out, fmt.Sprintf("host %s has not yet checked that %s serves %s (each host checks a staged pair on the next reconciliation pass)",
				h.HostID, provider, model))
		case !p.Served:
			out = append(out, fmt.Sprintf("host %s: %s does not serve %s: %s", h.HostID, provider, model, pa.Words(p.Reason)))
		}
	}
	return out
}

// AssistantModel is one model of the price list as the staff console shows
// it: the price, and one question's worst case at the staged row's caps.
type AssistantModel struct {
	ID         string  `json:"id"`
	InPerMTok  float64 `json:"in_per_mtok"`
	OutPerMTok float64 `json:"out_per_mtok"`
	// CacheWritePerMTok and PromptBound let the console recompute the worst
	// case as staff edit the caps (platformassistant.EstimateUSD).
	CacheWritePerMTok float64 `json:"cache_write_per_mtok"`
	PromptBound       int64   `json:"prompt_bound"`
	WorstCaseUSD      float64 `json:"worst_case_usd"`
	Usable            bool    `json:"usable"`
	Reason            string  `json:"reason,omitempty"`
	LongContextTier   bool    `json:"long_context_tier,omitempty"`
}

// AssistantModels prices every model of the price list against the staged
// row (nil: the defaults): the row with that model in place, checked exactly
// as the composer checks it. An unpriced model or one whose worst case is
// over the org daily cap is listed, not usable, with the reason in words.
func AssistantModels(staged *pc.AssistantAvailability) []AssistantModel {
	cat := assistantCatalog()
	ids := paprice.Models()
	out := make([]AssistantModel, 0, len(ids))
	for _, id := range ids {
		row := pc.AssistantAvailability{}
		if staged != nil {
			row = *staged
		}
		enabled := true
		row.Enabled, row.Model = &enabled, &id
		m := AssistantModel{ID: id}
		base := pa.Defaults()
		base.Enabled = true
		s, err := pa.Resolve(base, pa.OverrideFrom(&row), cat)
		if err == nil {
			m.InPerMTok, m.OutPerMTok = s.Price.InPerMTok, s.Price.OutPerMTok
			m.CacheWritePerMTok, m.PromptBound = s.Price.CacheWritePerMTok, s.MaxPromptTokens
			m.LongContextTier = s.Price.LongContextFactor > 1
			m.WorstCaseUSD = pa.EstimateUSD(s, s.MaxRounds)
		}
		ok, reason := pa.SettingsStatus(s, err)
		m.Usable = ok
		if !ok {
			m.Reason = pa.Words(reason)
		}
		out = append(out, m)
	}
	return out
}

// harnessOf is the row's harness choice ("" when it names none).
func harnessOf(a *pc.AssistantAvailability) string {
	if h := a.HarnessChoice(); h != nil {
		return *h
	}
	return ""
}
