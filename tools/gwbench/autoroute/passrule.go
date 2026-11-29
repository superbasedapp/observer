package autoroute

import (
	"fmt"
	"sort"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// MinCostReduction is the T16 cost bar: auto's total cost at least 30%
// below always-frontier's on the same tasks.
const MinCostReduction = 0.30

// costEpsilon absorbs float summation noise at the bar (a sum of a hundred
// 0.7s is not exactly 70).
const costEpsilon = 1e-9

// TaskRow is one task sent through one arm in one repeat.
type TaskRow struct {
	Repeat   int    `json:"repeat"`
	Arm      string `json:"arm"`
	TaskID   string `json:"task_id"`
	Category string `json:"category"`
	Model    string `json:"model"`
	Status   int    `json:"status"`
	Pass     bool   `json:"pass"`
	Cost     Cost   `json:"cost"`
}

// CategoryMix is one arm's tasks in one category: how many, how many
// passed, and which models served them.
type CategoryMix struct {
	Tasks  int            `json:"tasks"`
	Passes int            `json:"passes"`
	Models map[string]int `json:"models"`
}

// ArmTotals is one arm over every task and repeat.
type ArmTotals struct {
	Arm           string                 `json:"arm"`
	Tasks         int                    `json:"tasks"`
	Passes        int                    `json:"passes"`
	Success       stats.Interval         `json:"success_wilson"`
	Cost          Cost                   `json:"cost"`
	USDPerSuccess float64                `json:"usd_per_success"`
	PerRepeatUSD  map[int]float64        `json:"per_repeat_usd"`
	Models        map[string]int         `json:"models"`
	ByCategory    map[string]CategoryMix `json:"by_category"`
}

// Totals sums one arm's rows.
func Totals(arm string, rows []TaskRow) ArmTotals {
	t := ArmTotals{Arm: arm, PerRepeatUSD: map[int]float64{}, Models: map[string]int{}, ByCategory: map[string]CategoryMix{}}
	for _, r := range rows {
		if r.Arm != arm {
			continue
		}
		t.Tasks++
		cm := t.ByCategory[r.Category]
		if cm.Models == nil {
			cm.Models = map[string]int{}
		}
		cm.Tasks++
		if r.Pass {
			t.Passes++
			cm.Passes++
		}
		if r.Model != "" {
			t.Models[r.Model]++
			cm.Models[r.Model]++
		}
		t.ByCategory[r.Category] = cm
		t.Cost = t.Cost.Add(r.Cost)
		t.PerRepeatUSD[r.Repeat] += r.Cost.TotalUSD
	}
	t.Success = stats.Wilson(t.Passes, t.Tasks, stats.Z95)
	if t.Passes > 0 {
		t.USDPerSuccess = t.Cost.TotalUSD / float64(t.Passes)
	}
	return t
}

// Verdict is the T16 / D2 pass rule's outcome.
type Verdict struct {
	TaskSet string `json:"task_set"`
	// T16 is true only on RouterArena; elsewhere the verdict is a D2 or
	// plumbing check (T16Scope).
	T16 bool `json:"t16"`
	// SuccessPosition is where auto's success point lies against
	// always-frontier's 95% Wilson interval: "below", "inside" or "above".
	SuccessPosition string `json:"success_position"`
	SuccessOK       bool   `json:"success_ok"`
	// CostReduction is 1 - auto/frontier over the pooled totals (every task
	// of every repeat); the rule reads it. PerRepeatReduction is the median
	// and 95% bootstrap interval of the same ratio per repeat, for context.
	CostReduction      float64        `json:"cost_reduction"`
	PerRepeatReduction stats.Interval `json:"cost_reduction_per_repeat"`
	CostOK             bool           `json:"cost_ok"`
	Complete           bool           `json:"cost_complete"`
	Pass               bool           `json:"pass"`
	Reasons            []string       `json:"reasons"`
}

// PassRule applies "auto's success inside the 95% CI of always-frontier at
// >= 30% lower cost". A success point above the interval passes too (better
// than frontier is not a failure). The rule refuses (Pass false) when a
// served model had no price, when frontier cost nothing, or when either arm
// ran no task.
func PassRule(taskSet string, frontier, auto ArmTotals) Verdict {
	v := Verdict{TaskSet: taskSet, T16: taskSet == RouterArenaName, Complete: frontier.Cost.Complete() && auto.Cost.Complete()}
	if frontier.Tasks == 0 || auto.Tasks == 0 {
		v.SuccessPosition = "unknown"
		v.Reasons = append(v.Reasons, "an arm ran no task")
		return v
	}
	ci := frontier.Success
	switch p := auto.Success.Point; {
	case p < ci.Lo:
		v.SuccessPosition = "below"
	case p > ci.Hi:
		v.SuccessPosition = "above"
	default:
		v.SuccessPosition = "inside"
	}
	v.SuccessOK = v.SuccessPosition != "below"
	v.Reasons = append(v.Reasons, fmt.Sprintf("auto success %.3f is %s always-frontier's 95%% Wilson CI [%.3f, %.3f]", auto.Success.Point, v.SuccessPosition, ci.Lo, ci.Hi))
	if frontier.Cost.TotalUSD > 0 {
		v.CostReduction = 1 - auto.Cost.TotalUSD/frontier.Cost.TotalUSD
		v.CostOK = v.CostReduction >= MinCostReduction-costEpsilon
		v.Reasons = append(v.Reasons, fmt.Sprintf("auto total $%.6f vs always-frontier $%.6f: %.1f%% lower (bar %.0f%%)",
			auto.Cost.TotalUSD, frontier.Cost.TotalUSD, 100*v.CostReduction, 100*MinCostReduction))
	} else {
		v.Reasons = append(v.Reasons, "always-frontier cost $0: the cost reduction is undefined")
	}
	var reps []int
	for r := range frontier.PerRepeatUSD {
		reps = append(reps, r)
	}
	sort.Ints(reps)
	var red []float64
	for _, r := range reps {
		f, a := frontier.PerRepeatUSD[r], auto.PerRepeatUSD[r]
		if _, ok := auto.PerRepeatUSD[r]; ok && f > 0 {
			red = append(red, 1-a/f)
		}
	}
	v.PerRepeatReduction = stats.MedianCI(red)
	if !v.Complete {
		v.Reasons = append(v.Reasons, fmt.Sprintf("cost incomplete: unpriced models %v", append(frontier.Cost.Unpriced, auto.Cost.Unpriced...)))
	}
	v.Pass = v.SuccessOK && v.CostOK && v.Complete
	if !v.T16 {
		v.Reasons = append(v.Reasons, fmt.Sprintf("task set %q is not RouterArena: a D2 or plumbing check, not a T16 claim", taskSet))
	}
	return v
}
