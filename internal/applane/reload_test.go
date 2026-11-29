package applane

import (
	"reflect"
	"slices"
	"testing"
)

// TestLaneReloadPlanRules is one case per row of reloadRules, in table order.
func TestLaneReloadPlanRules(t *testing.T) {
	t.Parallel()
	live := map[string]string{"openai": "https://api.openai.com/"}
	withAnthropic := map[string]string{"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}
	listOld := map[string][]string{"openai": {"gpt-5-nano"}}
	listNew := map[string][]string{"openai": {"gpt-5-nano"}, "anthropic": {"claude-haiku-*"}}
	for _, tc := range []struct {
		name       string
		in         ReloadInput
		wantAction ReloadAction
		wantReason string
	}{
		{"1 org table in force", ReloadInput{OrgTableInForce: true, LiveKnown: true, LiveUpstreams: live, ConfigUpstreams: withAnthropic, ModelsSwappable: true}, ReloadRestart, ReasonOrgTable},
		{"2 no live table", ReloadInput{LiveKnown: false, ConfigUpstreams: withAnthropic, ModelsSwappable: true}, ReloadRestart, ReasonNoLiveTable},
		{"3 unchanged (the live table's trailing slash is the same URL)", ReloadInput{LiveKnown: true, LiveUpstreams: live, ConfigUpstreams: map[string]string{"openai": "https://api.openai.com"}, LiveModels: listOld, ConfigModels: listOld}, ReloadNone, ReasonUnchanged},
		{"4 list changed, not swappable", ReloadInput{LiveKnown: true, LiveUpstreams: live, ConfigUpstreams: withAnthropic, LiveModels: listOld, ConfigModels: listNew}, ReloadRestart, ReasonModelsNotSwappable},
		{"5 lanes only", ReloadInput{LiveKnown: true, LiveUpstreams: live, ConfigUpstreams: withAnthropic, LiveModels: listOld, ConfigModels: listOld}, ReloadApply, ReasonLanes},
		{"6 lanes and list", ReloadInput{LiveKnown: true, LiveUpstreams: live, ConfigUpstreams: withAnthropic, LiveModels: listOld, ConfigModels: listNew, ModelsSwappable: true}, ReloadApply, ReasonLanesAndModels},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanReload(tc.in)
			if got.Action != tc.wantAction || got.Reason != tc.wantReason {
				t.Fatalf("PlanReload = %s/%s, want %s/%s", got.Action, got.Reason, tc.wantAction, tc.wantReason)
			}
			if got.Action != ReloadApply && len(got.Steps) != 0 {
				t.Fatalf("a %s plan carries steps: %+v", got.Action, got.Steps)
			}
		})
	}
	if n := len(reloadRules); n != 6 {
		t.Fatalf("reloadRules has %d rows; add a case above for every row", n)
	}
}

// TestLaneReloadPlanLanesOnlyIsOneInstall: a lanes-only change is one table
// install of config's table, and the change lists say what moved.
func TestLaneReloadPlanLanesOnlyIsOneInstall(t *testing.T) {
	t.Parallel()
	got := PlanReload(ReloadInput{
		LiveKnown:         true,
		LiveUpstreams:     map[string]string{"openai": "https://api.openai.com", "old": "https://old.example.com", "groq": "https://api.groq.com/openai"},
		ConfigUpstreams:   map[string]string{"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com", "groq": "https://groq.example.com"},
		ConfigAutoDefault: "openai",
	})
	if got.Action != ReloadApply || len(got.Steps) != 1 {
		t.Fatalf("plan = %+v, want one install", got)
	}
	s := got.Steps[0]
	if !s.Lanes || s.Models || s.AutoDefault != "openai" || len(s.Upstreams) != 3 || s.Upstreams["anthropic"] != "https://api.anthropic.com" {
		t.Fatalf("step = %+v, want config's table", s)
	}
	if !slices.Equal(got.Added, []string{"anthropic"}) || !slices.Equal(got.Removed, []string{"old"}) || !slices.Equal(got.Repointed, []string{"groq"}) {
		t.Fatalf("changes = +%v -%v ~%v", got.Added, got.Removed, got.Repointed)
	}
}

// TestLaneReloadPlanListBeforeNewLane pins the safety order of rule 6: a lane
// added or repointed under a new model list is installed only after the
// list, and a removed or repointed lane stops before the list changes, so no
// lane is ever served without the list config gives it.
func TestLaneReloadPlanListBeforeNewLane(t *testing.T) {
	t.Parallel()
	in := ReloadInput{
		LiveKnown:         true,
		ModelsSwappable:   true,
		LiveUpstreams:     map[string]string{"openai": "https://api.openai.com", "groq": "https://api.groq.com/openai", "gone": "https://gone.example.com"},
		LiveAutoDefault:   "gone",
		LiveModels:        map[string][]string{"openai": {"gpt-5-nano"}},
		ConfigUpstreams:   map[string]string{"openai": "https://api.openai.com", "groq": "https://groq.example.com", "anthropic": "https://api.anthropic.com"},
		ConfigAutoDefault: "anthropic",
		ConfigModels:      map[string][]string{"openai": {"gpt-5-nano"}, "anthropic": {"claude-haiku-*"}, "groq": {"llama-*"}},
	}
	got := PlanReload(in)
	if got.Action != ReloadApply || got.Reason != ReasonLanesAndModels || len(got.Steps) != 3 {
		t.Fatalf("plan = %+v, want interim, list, table", got)
	}
	interim, list, full := got.Steps[0], got.Steps[1], got.Steps[2]
	if !interim.Lanes || !reflect.DeepEqual(interim.Upstreams, map[string]string{"openai": "https://api.openai.com"}) || interim.AutoDefault != "" {
		t.Fatalf("interim = %+v, want only the unchanged lane and no default", interim)
	}
	if !list.Models || !reflect.DeepEqual(list.ModelList, in.ConfigModels) {
		t.Fatalf("list step = %+v", list)
	}
	if !full.Lanes || !reflect.DeepEqual(full.Upstreams, in.ConfigUpstreams) || full.AutoDefault != "anthropic" {
		t.Fatalf("table step = %+v", full)
	}
}

// TestLaneReloadPlanListOnlySkipsTableSteps: a list-only change installs just
// the list; the interim and final tables equal the live one.
func TestLaneReloadPlanListOnlySkipsTableSteps(t *testing.T) {
	t.Parallel()
	lanes := map[string]string{"openai": "https://api.openai.com"}
	got := PlanReload(ReloadInput{
		LiveKnown: true, ModelsSwappable: true,
		LiveUpstreams: lanes, ConfigUpstreams: lanes,
		ConfigModels: map[string][]string{AllLanesKey: {"gpt-5-*"}},
	})
	if got.Action != ReloadApply || len(got.Steps) != 1 || !got.Steps[0].Models {
		t.Fatalf("plan = %+v, want the list step alone", got)
	}
}

// TestLaneReloadPlanRemovalOnlyUnderListChange: removing a lane together with its
// own list stops the lane first and then swaps the list; no final install is
// needed because the interim table is config's table.
func TestLaneReloadPlanRemovalOnlyUnderListChange(t *testing.T) {
	t.Parallel()
	got := PlanReload(ReloadInput{
		LiveKnown: true, ModelsSwappable: true,
		LiveUpstreams:   map[string]string{"openai": "https://api.openai.com", "groq": "https://api.groq.com/openai"},
		LiveModels:      map[string][]string{"groq": {"llama-*"}},
		ConfigUpstreams: map[string]string{"openai": "https://api.openai.com"},
	})
	if len(got.Steps) != 2 || !got.Steps[0].Lanes || !got.Steps[1].Models {
		t.Fatalf("plan = %+v, want table then list", got)
	}
	if _, ok := got.Steps[0].Upstreams["groq"]; ok {
		t.Fatalf("the removed lane is still in the first install: %+v", got.Steps[0])
	}
}
