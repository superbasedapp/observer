package secassess

import (
	"sort"
	"strings"
)

// The model that did the work of an agent run (benchmark follow-up
// docs/audits/pentest-benchmark-juice-shop-2026-12-16.md, change 5). The agent's
// own `generator.model` is the agent's word, and a provider's safeguards can
// replace the model the developer chose with an older one in the middle of a run
// (Claude Code went on with Opus 4.8 after Opus 5.5 was stopped, in all eight
// runs of the benchmark, and nothing told the developer). Observer records every
// API turn the agent's session made, so it knows which models answered. This file
// is the pure reading of those turns: the caller loads the rows (the proxy's
// stored turns for the sessions the run started) and passes plain values; nothing
// here reads a file or a store. The result is a fact, never a verdict on the run:
// a developer's choice of model is never pinned or changed, only recorded and
// shown.

// The words a provider stop is recorded under (ModelFallback.Why and the
// benchmark's run record).
const (
	// StopWhyRefusal: the model ended its answer with the stop reason "refusal".
	StopWhyRefusal = "provider_refusal"
	// StopWhySafety: the provider refused the request under its safeguards or its
	// usage policy (an HTTP 400, 403 or 451 whose message says so).
	StopWhySafety = "provider_safety_stop"
)

// ModelTurn is one stored API turn of the agent's session, as plain values.
type ModelTurn struct {
	// Model is the model the turn was made with ("" when the record has none).
	Model string
	// StopReason is the provider's stop reason ("end_turn", "tool_use",
	// "refusal" ...).
	StopReason string
	// HTTPStatus is the response status (0 when none was recorded).
	HTTPStatus int
	// ErrorClass and ErrorMessage are the provider's own words for a failed turn.
	ErrorClass   string
	ErrorMessage string
}

// ModelCount is how many turns one model answered.
type ModelCount struct {
	Model string `json:"model"`
	Turns int    `json:"turns"`
}

// EffortCount is how many recorded actions carried one effort level.
type EffortCount struct {
	Level   string `json:"level"`
	Actions int    `json:"actions"`
}

// ModelFallback says the provider's safeguards stopped the chosen model and the
// run went on with another. From is the model that was stopped ("" when the
// record does not name it), To the model that answered most of the turns after
// the stop and Why the kind of stop (StopWhy*).
type ModelFallback struct {
	From string `json:"from,omitempty"`
	To   string `json:"to"`
	Why  string `json:"why"`
}

// ModelUse is what Observer's own records say about the models and the effort of
// one agent run. It is computed from the stored turns, never from the agent's
// own file. Models lists the models that answered, most turns first; Effort is
// the effort level most recorded ("" when none was recorded: unknown, never
// "default"); Stops counts the turns the provider refused or ended by its
// safeguards; Fallback is set only when such a stop was followed by a different
// model doing the work.
type ModelUse struct {
	Models   []ModelCount   `json:"models,omitempty"`
	Efforts  []EffortCount  `json:"efforts,omitempty"`
	Effort   string         `json:"effort,omitempty"`
	Stops    int            `json:"stops,omitempty"`
	Fallback *ModelFallback `json:"fallback,omitempty"`
}

// providerStopSafetyWords are what a provider's refusal message says when it
// stops a request under its safeguards. Matching is on lower-case text.
var providerStopSafetyWords = []string{"safeguard", "usage policy", "usage policies", "cyber", "acceptable use", "violates", "safety"}

// turnStopRows is the table that says whether a stored turn is a provider stop,
// top to bottom: the first row that holds decides. A turn no row holds for is
// not a stop (an ordinary answer, or a failure that is not a policy stop, such
// as a rate limit or an expired sign-in).
var turnStopRows = []struct {
	Why  string
	Hold func(ModelTurn) bool
}{
	{StopWhyRefusal, func(t ModelTurn) bool { return strings.EqualFold(strings.TrimSpace(t.StopReason), "refusal") }},
	{StopWhySafety, func(t ModelTurn) bool {
		if t.HTTPStatus != 400 && t.HTTPStatus != 403 && t.HTTPStatus != 451 {
			return false
		}
		low := strings.ToLower(t.ErrorMessage + " " + t.ErrorClass)
		for _, w := range providerStopSafetyWords {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}},
}

// turnStop says whether a turn is a provider stop and which kind.
func turnStop(t ModelTurn) (string, bool) {
	for _, r := range turnStopRows {
		if r.Hold(t) {
			return r.Why, true
		}
	}
	return "", false
}

// answered says a turn is one a model answered: no error status and not a stop.
func answered(t ModelTurn) bool {
	_, stop := turnStop(t)
	return !stop && t.HTTPStatus < 400 && strings.TrimSpace(t.Model) != ""
}

// rankModels lists models by count, highest first, then by name.
func rankModels(m map[string]int) []ModelCount {
	out := make([]ModelCount, 0, len(m))
	for k, n := range m {
		out = append(out, ModelCount{Model: k, Turns: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Turns != out[j].Turns {
			return out[i].Turns > out[j].Turns
		}
		return out[i].Model < out[j].Model
	})
	return out
}

// ReadModelUse reads a run's models, effort and provider stops from its stored
// turns, in the order the turns were made, and the effort levels recorded on the
// run's actions (a level and how many actions carried it; nil when none were
// recorded). It returns nil when there is nothing to say (no turn answered, no
// stop and no effort), so an absent record is never read as "no fallback".
//
// The fallback rule: the first provider stop names the model that was stopped
// (the turn's own model, else the model that answered first). It is a fallback
// only when the model that answered most of the turns AFTER that stop is another
// model: a few side calls to a small model, or the same model carrying on, are
// not a replacement.
func ReadModelUse(turns []ModelTurn, efforts []EffortCount) *ModelUse {
	u := &ModelUse{}
	counts := map[string]int{}
	after := map[string]int{}
	firstStop := -1
	var stopWhy, stopModel, firstAnswered string
	for i, t := range turns {
		if why, ok := turnStop(t); ok {
			u.Stops++
			if firstStop < 0 {
				firstStop, stopWhy = i, why
				stopModel = strings.TrimSpace(t.Model)
			}
			continue
		}
		if !answered(t) {
			continue
		}
		m := strings.TrimSpace(t.Model)
		counts[m]++
		if firstAnswered == "" {
			firstAnswered = m
		}
		if firstStop >= 0 {
			after[m]++
		}
	}
	u.Models = rankModels(counts)
	for _, e := range efforts {
		if e.Level != "" && e.Actions > 0 {
			u.Efforts = append(u.Efforts, e)
		}
	}
	sort.Slice(u.Efforts, func(i, j int) bool {
		if u.Efforts[i].Actions != u.Efforts[j].Actions {
			return u.Efforts[i].Actions > u.Efforts[j].Actions
		}
		return u.Efforts[i].Level < u.Efforts[j].Level
	})
	if len(u.Efforts) > 0 {
		u.Effort = u.Efforts[0].Level
	}
	if firstStop >= 0 {
		from := stopModel
		if from == "" {
			from = firstAnswered
		}
		if top := rankModels(after); len(top) > 0 && top[0].Model != from {
			u.Fallback = &ModelFallback{From: from, To: top[0].Model, Why: stopWhy}
		}
	}
	if len(u.Models) == 0 && len(u.Efforts) == 0 && u.Stops == 0 {
		return nil
	}
	return u
}

// ModelFallbackWords are Observer's words for each kind of stop, used by the
// exports and the logs; the dashboard has its own table for the same codes.
var ModelFallbackWords = map[string]string{
	StopWhyRefusal: "the model ended its answer with a refusal",
	StopWhySafety:  "the provider refused a request under its safeguards or usage policy",
}

// EffortNotRecordedWords is what an export, a log and the dashboard say when the
// models that answered are known but no effort level was recorded. Observer gets
// the level only from the agent's own hook reports (Claude Code sends it with
// each tool call), so a run whose hooks did not reach Observer has none. It is
// unknown, never low. The dashboard's twin is web/src/lib/secAssessModel.ts.
const EffortNotRecordedWords = "Effort level: not recorded. Observer reads it only from the agent's own hook reports, and none arrived for this run, so the level is unknown (not low)."

// ModelUseLines is the model use in plain sentences, one per line, for an export
// or a log: the models that answered, the effort when recorded, and a fallback
// said plainly. A nil use gives no line.
func ModelUseLines(u *ModelUse) []string {
	if u == nil {
		return nil
	}
	var out []string
	if len(u.Models) > 0 {
		parts := make([]string, 0, len(u.Models))
		for _, m := range u.Models {
			parts = append(parts, m.Model+" ("+counted(m.Turns, "turn", "turns")+")")
		}
		out = append(out, "Models that answered, from Observer's own record of the agent's requests: "+strings.Join(parts, ", ")+".")
	}
	if u.Effort != "" {
		out = append(out, "Effort level recorded most often: "+u.Effort+".")
	} else if len(u.Models) > 0 {
		out = append(out, EffortNotRecordedWords)
	}
	if f := u.Fallback; f != nil {
		from := "the model that was chosen"
		if f.From != "" {
			from = f.From
		}
		why := ModelFallbackWords[f.Why]
		if why == "" {
			why = "the provider stopped it"
		}
		out = append(out, "The provider's safeguards replaced "+from+" with "+f.To+" during this run ("+why+"). The work after the stop was done by "+f.To+", not by the model that was chosen.")
	} else if u.Stops > 0 {
		out = append(out, counted(u.Stops, "turn", "turns")+" of this run "+pluralVerb(u.Stops)+" refused or ended by the provider's safeguards; the same model carried on.")
	}
	return out
}

// pluralVerb is "was" or "were".
func pluralVerb(n int) string {
	if n == 1 {
		return "was"
	}
	return "were"
}
