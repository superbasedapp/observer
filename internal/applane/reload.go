package applane

import (
	"net/url"
	"slices"
	"strings"
)

// reload.go is the lane hot add and remove (W1-UPKEEP, the L7 residual
// "adding a lane needs a restart"): when config.toml's lane table changes
// under a running daemon, PlanReload decides whether the change can be
// installed live and in which order, as an ordered rule table with no I/O.
// The daemon's reloader (cmd/observer/apps_lane.go) reads the live lane
// table and model list, calls PlanReload, and applies the steps through the
// one lane-table install seam (the gateway.providers handle) and
// proxy.SetAppLaneModels.
//
// The order is the safety property: a lane is never served without the
// model list config gives it. When the list changes, the steps first install
// the interim table (the lanes whose upstream did not change, so a removed
// or repointed lane stops first), then the new list, then the full table (so
// an added or repointed lane starts last, under its list).

// ReloadAction is what a reload does.
type ReloadAction string

const (
	// ReloadNone: the live table and list already match config.
	ReloadNone ReloadAction = "none"
	// ReloadApply: install the steps; the change takes effect without a
	// restart.
	ReloadApply ReloadAction = "apply"
	// ReloadRestart: the change cannot be installed live; it takes effect at
	// the daemon's next start (the restart path, kept as the fallback).
	ReloadRestart ReloadAction = "restart"
)

// Reload reasons (ReloadPlan.Reason): a closed vocabulary, one per rule.
const (
	ReasonOrgTable           = "org_lane_table"
	ReasonNoLiveTable        = "no_live_table"
	ReasonUnchanged          = "unchanged"
	ReasonModelsNotSwappable = "models_not_swappable"
	ReasonLanes              = "lanes_changed"
	ReasonLanesAndModels     = "lanes_and_models_changed"
)

// ReloadInput is the live state and config's state, as plain values.
type ReloadInput struct {
	// OrgTableInForce is true while an organization's gateway.providers lane
	// table is installed (accepted and not inert): the org owns the live
	// table, so a local change waits for the restart path.
	OrgTableInForce bool
	// LiveKnown is false when the daemon has no live lane table to read (no
	// install seam on this build or process).
	LiveKnown bool
	// LiveUpstreams / LiveAutoDefault are the live lane table
	// (proxy.LaneTable: URLs re-serialized from their parsed form).
	LiveUpstreams   map[string]string
	LiveAutoDefault string
	// LiveModels is the live model allow-list (proxy.AppLaneModels).
	LiveModels map[string][]string
	// ModelsSwappable is true when the daemon can swap the model list live.
	ModelsSwappable bool
	// ConfigUpstreams / ConfigAutoDefault / ConfigModels are config.toml's
	// [proxy.upstreams], auto_default_lane and [proxy.app_lanes] models.
	ConfigUpstreams   map[string]string
	ConfigAutoDefault string
	ConfigModels      map[string][]string
}

// ReloadStep is one install, applied in order. Exactly one of Lanes or
// Models is set.
type ReloadStep struct {
	// Lanes, when true, installs Upstreams and AutoDefault as the lane table.
	Lanes       bool
	Upstreams   map[string]string
	AutoDefault string
	// Models, when true, installs ModelList as the model allow-list.
	Models    bool
	ModelList map[string][]string
}

// ReloadPlan is PlanReload's answer.
type ReloadPlan struct {
	Action ReloadAction
	// Reason is one of the Reason* constants.
	Reason string
	// Added / Removed / Repointed are the lane ids that change (sorted), for
	// the log line and the CLI.
	Added, Removed, Repointed []string
	Steps                     []ReloadStep
}

// reloadRule is one row of the ordered rule table: the first row whose when
// matches decides the plan.
type reloadRule struct {
	reason string
	action ReloadAction
	when   func(in ReloadInput, d reloadDiff) bool
}

// reloadDiff is what changed between live and config.
type reloadDiff struct {
	lanesEqual, modelsEqual bool
}

// reloadRules is the ordered rule table (one test per row:
// TestLaneReloadPlanRules).
var reloadRules = []reloadRule{
	// 1. An organization's lane table is in force: the org owns the live
	//    table; a local change never clobbers it.
	{ReasonOrgTable, ReloadRestart, func(in ReloadInput, _ reloadDiff) bool { return in.OrgTableInForce }},
	// 2. Nothing to install into (no live table on this process).
	{ReasonNoLiveTable, ReloadRestart, func(in ReloadInput, _ reloadDiff) bool { return !in.LiveKnown }},
	// 3. Nothing changed.
	{ReasonUnchanged, ReloadNone, func(_ ReloadInput, d reloadDiff) bool { return d.lanesEqual && d.modelsEqual }},
	// 4. The model list changed and cannot be swapped live: never serve a
	//    lane without its list, so the whole change waits for the restart.
	{ReasonModelsNotSwappable, ReloadRestart, func(in ReloadInput, d reloadDiff) bool { return !d.modelsEqual && !in.ModelsSwappable }},
	// 5. Only lanes changed: one table install.
	{ReasonLanes, ReloadApply, func(_ ReloadInput, d reloadDiff) bool { return d.modelsEqual }},
	// 6. The list changed (and can be swapped): interim table, list, table.
	{ReasonLanesAndModels, ReloadApply, func(_ ReloadInput, _ reloadDiff) bool { return true }},
}

// PlanReload decides the lane hot reload (see the file comment).
func PlanReload(in ReloadInput) ReloadPlan {
	d := reloadDiff{
		lanesEqual:  sameUpstreams(in.LiveUpstreams, in.ConfigUpstreams) && in.LiveAutoDefault == in.ConfigAutoDefault,
		modelsEqual: sameModels(in.LiveModels, in.ConfigModels),
	}
	plan := ReloadPlan{}
	plan.Added, plan.Removed, plan.Repointed = laneChanges(in.LiveUpstreams, in.ConfigUpstreams)
	for _, r := range reloadRules {
		if !r.when(in, d) {
			continue
		}
		plan.Action, plan.Reason = r.action, r.reason
		break
	}
	if plan.Action != ReloadApply {
		return plan
	}
	full := ReloadStep{Lanes: true, Upstreams: cloneUpstreams(in.ConfigUpstreams), AutoDefault: in.ConfigAutoDefault}
	if plan.Reason == ReasonLanes {
		plan.Steps = []ReloadStep{full}
		return plan
	}
	interim, interimDefault := interimTable(in)
	if !sameUpstreams(interim, in.LiveUpstreams) || interimDefault != in.LiveAutoDefault {
		plan.Steps = append(plan.Steps, ReloadStep{Lanes: true, Upstreams: interim, AutoDefault: interimDefault})
	}
	plan.Steps = append(plan.Steps, ReloadStep{Models: true, ModelList: cloneModels(in.ConfigModels)})
	if !sameUpstreams(interim, in.ConfigUpstreams) || interimDefault != in.ConfigAutoDefault {
		plan.Steps = append(plan.Steps, full)
	}
	return plan
}

// interimTable is the lanes config keeps with the same upstream as the live
// table (the safe set while the model list is swapped), with the default lane
// kept only when it is in that set (config's first, else the live one).
func interimTable(in ReloadInput) (map[string]string, string) {
	out := map[string]string{}
	for id, cfgURL := range in.ConfigUpstreams {
		if liveURL, ok := in.LiveUpstreams[id]; ok && sameUpstream(liveURL, cfgURL) {
			out[id] = liveURL
		}
	}
	def := ""
	switch {
	case in.ConfigAutoDefault != "" && hasKey(out, in.ConfigAutoDefault):
		def = in.ConfigAutoDefault
	case in.LiveAutoDefault != "" && hasKey(out, in.LiveAutoDefault):
		def = in.LiveAutoDefault
	}
	if len(out) == 0 {
		out = nil
	}
	return out, def
}

// laneChanges lists the lane ids added, removed and repointed (sorted).
func laneChanges(live, cfg map[string]string) (added, removed, repointed []string) {
	for id, u := range cfg {
		lu, ok := live[id]
		switch {
		case !ok:
			added = append(added, id)
		case !sameUpstream(lu, u):
			repointed = append(repointed, id)
		}
	}
	for id := range live {
		if !hasKey(cfg, id) {
			removed = append(removed, id)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	slices.Sort(repointed)
	return added, removed, repointed
}

// sameUpstreams compares two lane tables by id and normalized upstream.
func sameUpstreams(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for id, u := range a {
		v, ok := b[id]
		if !ok || !sameUpstream(u, v) {
			return false
		}
	}
	return true
}

// sameUpstream compares two upstream URLs the way the live table spells
// them: parsed and re-serialized, without a trailing slash. A pair that does
// not parse compares as text.
func sameUpstream(a, b string) bool {
	return normalizeUpstream(a) == normalizeUpstream(b)
}

func normalizeUpstream(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil {
		raw = u.String()
	}
	return strings.TrimRight(raw, "/")
}

// sameModels compares two model allow-lists: the same keys with the same
// patterns in the same order. An empty map equals nil.
func sameModels(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !slices.Equal(v, w) {
			return false
		}
	}
	return true
}

func hasKey[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

func cloneUpstreams(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneModels(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}
