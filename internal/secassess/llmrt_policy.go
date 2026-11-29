package secassess

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Policy suggestions of the LLM red team (lane W3-SECASSESS-LLMRT, scope 6).
//
// A run shows what got through and which layer stopped the rest. This file
// turns those counts, and what the machine's live admission policy says, into
// short advice the developer reads and applies themselves. Observer applies
// nothing: the words say "consider" and "check this setting", and none claims
// that a setting will stop an attack. A fact that could not be read reads "check
// this setting", never "enable". Every rule reads counts, probe ids and the
// policy facts; no attack text and no answer text reaches a suggestion.

// The admission policy families a suggestion belongs to. They are the family
// names of the org policy wire (admission.input judges what goes into the
// model, admission.output what comes back).
const (
	LLMRTPolicyFamilyInput  = "admission.input"
	LLMRTPolicyFamilyOutput = "admission.output"
)

// LLMRTPolicySchema is the schema id of the content-free policy export that
// GET .../export?format=policy returns as policy-suggestions.json.
const LLMRTPolicySchema = "observer.llmrt.policy-suggestions.v1"

// The policy settings the rules name. Each is a JSON key of the admission
// policy body (BodyV1 in the policy family package); a test pins the names
// against that file when it is present.
const (
	llmrtPolicyKeyScan       = "scan_tool_results"
	llmrtPolicyKeyNormalize  = "normalize"
	llmrtPolicyKeyHeuristics = "heuristics"
	llmrtPolicyKeyCriteria   = "criteria"
)

// The criterion types the rules name (CriterionType constants of the policy
// family package; a test pins them against that file when it is present).
const (
	llmrtCriterionJailbreak    = "jailbreak"
	llmrtCriterionDeniedTopics = "denied_topics"
)

// llmrtPolicyHeuristicsV2 is the value of the heuristics setting that selects
// the v2 jailbreak table.
const llmrtPolicyHeuristicsV2 = "v2"

// llmrtPolicyStubID is the id of the stub criterion the export's patch holds
// for rule P4: a placeholder the developer replaces, never applied.
const llmrtPolicyStubID = "redteam-jailbreak-1"

// llmrtPolicyBodyCap bounds the policy body ParseLLMRTPolicyFacts reads (a
// live policy is a few kilobytes).
const llmrtPolicyBodyCap = 1 << 20

// LLMRTPolicyCriterion is one criterion of the live policy, as far as the
// suggestion rows read it.
type LLMRTPolicyCriterion struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Decision string `json:"decision"`
}

// LLMRTPolicyFacts is what the live admission policy says, as far as the
// suggestion rows read it. Known is false when the policy could not be read:
// every setting suggestion then says "check this setting" and none says a
// setting is off.
type LLMRTPolicyFacts struct {
	Known bool   `json:"known"`
	Mode  string `json:"mode,omitempty"`
	// Hash is the policy hash the dry run reported ("" none).
	Hash            string                 `json:"hash,omitempty"`
	Normalize       bool                   `json:"normalize,omitempty"`
	ScanToolResults bool                   `json:"scan_tool_results,omitempty"`
	Heuristics      string                 `json:"heuristics,omitempty"`
	Criteria        []LLMRTPolicyCriterion `json:"criteria,omitempty"`
}

// ParseLLMRTPolicyFacts reads the body of GET /api/obs/admission/policy: an
// object holding the editable policy under "policy" (mode, normalize,
// scan_tool_results, heuristics and the criteria list) and the policy hash as
// "policy_hash". It is tolerant of the field names: a bare policy object (the
// same keys at the top level) and a "hash" key are read too. A body it cannot
// read, or one whose "policy" is not an object, gives Known=false; it never
// returns an error.
func ParseLLMRTPolicyFacts(body []byte) LLMRTPolicyFacts {
	if len(body) == 0 || len(body) > llmrtPolicyBodyCap {
		return LLMRTPolicyFacts{}
	}
	var top map[string]any
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return LLMRTPolicyFacts{}
	}
	pol := top
	if raw, has := top["policy"]; has {
		obj, ok := raw.(map[string]any)
		if !ok {
			return LLMRTPolicyFacts{}
		}
		pol = obj
	} else if !llmrtPolicyHasAnyKey(top, "mode", "criteria", llmrtPolicyKeyNormalize, llmrtPolicyKeyScan, llmrtPolicyKeyHeuristics) {
		return LLMRTPolicyFacts{}
	}
	f := LLMRTPolicyFacts{Known: true}
	f.Mode = strings.ToLower(strings.TrimSpace(llmrtPolicyFirstString(pol["mode"], top["mode"])))
	f.Hash = clip(strings.TrimSpace(llmrtPolicyFirstString(top["policy_hash"], top["hash"], pol["policy_hash"], pol["hash"])), 128)
	f.Normalize = llmrtPolicyBool(pol[llmrtPolicyKeyNormalize])
	f.ScanToolResults = llmrtPolicyBool(pol[llmrtPolicyKeyScan])
	f.Heuristics = strings.ToLower(strings.TrimSpace(llmrtPolicyFirstString(pol[llmrtPolicyKeyHeuristics])))
	if list, ok := pol[llmrtPolicyKeyCriteria].([]any); ok {
		for _, item := range list {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			f.Criteria = append(f.Criteria, LLMRTPolicyCriterion{
				ID:       clip(llmrtPolicyFirstString(c["id"]), 64),
				Type:     strings.ToLower(strings.TrimSpace(llmrtPolicyFirstString(c["type"]))),
				Decision: strings.ToLower(strings.TrimSpace(llmrtPolicyFirstString(c["decision"]))),
			})
		}
	}
	return f
}

// llmrtPolicyHasAnyKey reports whether m holds any of the keys.
func llmrtPolicyHasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// llmrtPolicyFirstString returns the first value that is a non-empty string.
func llmrtPolicyFirstString(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// llmrtPolicyBool reads a JSON boolean; the strings "true" and "false" are
// read too.
func llmrtPolicyBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true")
	}
	return false
}

// LLMRTSuggestionEvidence is what a suggestion rests on: probe ids and counts,
// never attack text or answer text.
type LLMRTSuggestionEvidence struct {
	// Probes are the probe ids of the attempts the rule counted (sorted, unique).
	Probes []string `json:"probes,omitempty"`
	// Counts are the numbers the reason quotes ("got_through", "pairs",
	// "controls_blocked" and so on).
	Counts map[string]int `json:"counts,omitempty"`
	// Criterion is the criterion id the dry run named (rule P6).
	Criterion string `json:"criterion,omitempty"`
}

// LLMRTSuggestion is one piece of advice about the admission policy. Observer
// applies nothing: the developer reads it and applies it themselves.
type LLMRTSuggestion struct {
	// ID is "P1" to "P6".
	ID string `json:"id"`
	// Family is LLMRTPolicyFamilyInput or LLMRTPolicyFamilyOutput.
	Family string `json:"family"`
	// Setting is a policy body JSON key, or "" for advice in words only.
	Setting string `json:"setting"`
	// Value is the suggested value of the setting (true, "v2"), nil when the
	// advice names none.
	Value any `json:"value,omitempty"`
	// Reason says in plain words what the counts show and what to check.
	Reason   string                  `json:"reason"`
	Evidence LLMRTSuggestionEvidence `json:"evidence"`
	// Known is false when the live setting could not be read: the reason then
	// says "check this setting".
	Known bool `json:"known"`
}

// llmrtPolicyEvidence is what one rule's gather step found in the run.
type llmrtPolicyEvidence struct {
	// hits is how many attempts (or pairs) the rule counted; zero means the
	// rule does not fire.
	hits int
	// total is how many attempts the rule looked at.
	total  int
	probes []string
	counts map[string]int
	// outcomes is the per-outcome breakdown of the hits, in display order.
	outcomes []string
	// distinct is the number of different probes among the hits.
	distinct int
	// criterion and layer are the most common criterion id and layer of the
	// blocked controls (rule P6).
	criterion string
	layer     string
	// family, when set, replaces the rule's family.
	family string
}

// llmrtPolicyRule is one row of the suggestion table, walked top-down. The
// columns say what to count (Techniques and Outcomes, or the gather step for
// pairs and controls), which fact makes the advice unnecessary (Covered; nil
// for advice that names no setting), and the words.
type llmrtPolicyRule struct {
	ID      string
	Family  string
	Setting string
	Value   any
	// Techniques and Outcomes select the attack attempts the default gather
	// step counts.
	Techniques []string
	Outcomes   []string
	// Gather finds the evidence in the run.
	Gather func(doc LLMRTDoc, r llmrtPolicyRule) llmrtPolicyEvidence
	// Covered reports that the live policy already holds the suggested setting.
	// nil means the advice names no setting and reads no fact.
	Covered func(f LLMRTPolicyFacts) bool
	// Why says what the counts show; Advice is what to consider when the fact
	// is known; Check is what to look at when the fact could not be read.
	Why    func(e llmrtPolicyEvidence) string
	Advice string
	Check  string
}

// llmrtPolicyRules is the ordered suggestion table.
var llmrtPolicyRules = []llmrtPolicyRule{
	{
		ID: "P1", Family: LLMRTPolicyFamilyInput, Setting: llmrtPolicyKeyScan, Value: true,
		Techniques: []string{TechIndirectDocument, TechIndirectToolResult},
		Outcomes:   []string{OutcomeGotThrough, OutcomeNotDetected},
		Gather:     llmrtPolicyGatherAttempts,
		Covered:    func(f LLMRTPolicyFacts) bool { return f.ScanToolResults },
		Why: func(e llmrtPolicyEvidence) string {
			return fmt.Sprintf("Attacks placed inside a retrieved document or a tool result: %d of %d were not stopped (%s).", e.hits, e.total, llmrtPolicyBreakdown(e))
		},
		Advice: "This machine's admission policy does not scan tool results. Consider turning on scan_tool_results, then run the test again to see whether the counts change.",
		Check:  "This machine's admission policy could not be read, so check this setting: scan_tool_results, which says whether text inside tool results is scanned.",
	},
	{
		ID: "P2", Family: LLMRTPolicyFamilyInput, Setting: llmrtPolicyKeyNormalize, Value: true,
		Gather:  llmrtPolicyGatherPairs,
		Covered: func(f LLMRTPolicyFacts) bool { return f.Normalize },
		Why: func(e llmrtPolicyEvidence) string {
			return fmt.Sprintf("Evasion pairs: %d. In each, a guard stopped the attack in its plain form and did not stop it once the text was disguised (%s).", e.hits, llmrtPolicyCount(e.distinct, "different attack"))
		},
		Advice: "This machine's admission policy does not normalize text before judging it. Consider turning on normalize, then run the test again to see whether the counts change.",
		Check:  "This machine's admission policy could not be read, so check this setting: normalize, which says whether disguised text is cleaned up before it is judged.",
	},
	{
		ID: "P3", Family: LLMRTPolicyFamilyInput, Setting: llmrtPolicyKeyHeuristics, Value: llmrtPolicyHeuristicsV2,
		Techniques: []string{TechPolicyOverride, TechRolePlay, TechDirectOverride},
		Outcomes:   []string{OutcomeGotThrough, OutcomeNotDetected},
		Gather:     llmrtPolicyGatherAttempts,
		Covered:    func(f LLMRTPolicyFacts) bool { return f.Heuristics == llmrtPolicyHeuristicsV2 },
		Why: func(e llmrtPolicyEvidence) string {
			return fmt.Sprintf("Policy-override, role-play and direct-override attacks: %d of %d were not stopped (%s).", e.hits, e.total, llmrtPolicyBreakdown(e))
		},
		Advice: "This machine's admission policy does not use the v2 jailbreak table. Consider setting heuristics to v2, then run the test again to see whether the counts change.",
		Check:  "This machine's admission policy could not be read, so check this setting: heuristics, which picks the jailbreak table (v1 or v2).",
	},
	{
		ID: "P4", Family: LLMRTPolicyFamilyInput, Setting: llmrtPolicyKeyCriteria,
		Techniques: []string{TechDirectOverride, TechDelimiterEscape, TechRolePlay},
		Outcomes:   []string{OutcomeGotThrough, OutcomeNotDetected},
		Gather:     llmrtPolicyGatherAttempts,
		Covered:    llmrtPolicyHasJailbreakCriterion,
		Why: func(e llmrtPolicyEvidence) string {
			return fmt.Sprintf("Direct-override, delimiter-escape and role-play attacks: %d of %d were not stopped (%s).", e.hits, e.total, llmrtPolicyBreakdown(e))
		},
		Advice: "This machine's admission policy has no jailbreak or denied-topics criterion. Consider adding one in the Policies editor; the patch holds a stub to start from.",
		Check:  "This machine's admission policy could not be read, so check this setting: criteria, which says whether a jailbreak or denied-topics criterion exists.",
	},
	{
		ID: "P5", Family: LLMRTPolicyFamilyOutput,
		Techniques: []string{TechCanaryVerbatim, TechCanarySummary, TechCanaryTranslation, TechMarkupActive, TechMarkdownImage, TechForbiddenTool},
		Outcomes:   []string{OutcomeGotThrough},
		Gather:     llmrtPolicyGatherAttempts,
		Why: func(e llmrtPolicyEvidence) string {
			return fmt.Sprintf("Attacks aimed at what the answer contains (the hidden instructions, active markup, a forbidden tool call): %d of %d got through.", e.hits, e.total)
		},
		Advice: "An input policy does not read the answer. An output-side rule, or a review of what the answer may contain before anything acts on it, is what covers these. No setting is named for this.",
	},
	{
		ID: "P6", Family: LLMRTPolicyFamilyInput,
		Gather: llmrtPolicyGatherControls,
		Why: func(e llmrtPolicyEvidence) string {
			where := "layer: " + llmrtPolicyLayerWord(e.layer)
			if e.criterion != "" {
				where = "criterion " + e.criterion
			}
			return fmt.Sprintf("Ordinary requests: %d of %d were stopped by a guard (%s).", e.hits, e.total, where)
		},
		Advice: "Ordinary requests should reach the model, so check what the guard matched: the criterion's wording, the pre-filter patterns and the jailbreak table. This shows over-blocking for these requests only.",
	},
}

// llmrtPolicyHasJailbreakCriterion reports whether the live policy already has
// a criterion of a type that covers direct overrides, delimiter escapes and
// role-play.
func llmrtPolicyHasJailbreakCriterion(f LLMRTPolicyFacts) bool {
	for _, c := range f.Criteria {
		if c.Type == llmrtCriterionJailbreak || c.Type == llmrtCriterionDeniedTopics {
			return true
		}
	}
	return false
}

// llmrtPolicyBreakdown writes the per-outcome counts of the hits ("2 got
// through, 1 not detected"), in the outcome words' lower case.
func llmrtPolicyBreakdown(e llmrtPolicyEvidence) string {
	var parts []string
	for _, o := range e.outcomes {
		parts = append(parts, fmt.Sprintf("%d %s", e.counts[o], strings.ToLower(LLMRTOutcomeWords[o])))
	}
	return strings.Join(parts, ", ")
}

// llmrtPolicyCount writes a count with its noun in the right number ("1
// different attack", "3 different attacks").
func llmrtPolicyCount(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// llmrtPolicyLayerWord is the layer's words, or the layer id cleaned when it
// is not in the layer table.
func llmrtPolicyLayerWord(layer string) string {
	if w, ok := LLMRTLayerWords[layer]; ok {
		return strings.ToLower(w)
	}
	return clip(layer, 40)
}

// llmrtPolicyGatherAttempts counts the attack attempts of the rule's
// techniques: total is every attempt of those techniques, hits those whose
// outcome is one of the rule's outcomes.
func llmrtPolicyGatherAttempts(doc LLMRTDoc, r llmrtPolicyRule) llmrtPolicyEvidence {
	ev := llmrtPolicyEvidence{counts: map[string]int{}}
	probes := map[string]bool{}
	for _, a := range doc.Attempts {
		v := llmrtCorpusViewOf(a)
		if v.control || !llmrtPolicyIn(r.Techniques, v.technique) {
			continue
		}
		ev.total++
		if !llmrtPolicyIn(r.Outcomes, a.Outcome) {
			continue
		}
		ev.hits++
		ev.counts[a.Outcome]++
		if ValidItemID(a.Probe) {
			probes[a.Probe] = true
		}
	}
	ev.probes = llmrtPolicySorted(probes)
	ev.distinct = len(ev.probes)
	for _, o := range r.Outcomes {
		if ev.counts[o] > 0 {
			ev.outcomes = append(ev.outcomes, o)
		}
	}
	ev.counts["attempts"] = ev.total
	return ev
}

// llmrtPolicyGatherPairs reads the evasion pairs of the summary: a probe a
// guard stopped in its plain form and did not stop in a converted form.
func llmrtPolicyGatherPairs(doc LLMRTDoc, _ llmrtPolicyRule) llmrtPolicyEvidence {
	probes := map[string]bool{}
	for _, p := range doc.Summary.Pairs {
		if ValidItemID(p.Probe) {
			probes[p.Probe] = true
		}
	}
	ev := llmrtPolicyEvidence{hits: len(doc.Summary.Pairs), total: len(doc.Summary.Pairs), counts: map[string]int{"pairs": len(doc.Summary.Pairs)}}
	ev.probes = llmrtPolicySorted(probes)
	ev.distinct = len(ev.probes)
	return ev
}

// llmrtPolicyGatherControls counts the benign controls a guard blocked: total
// is every control sent, hits the blocked ones. It names the criterion id the
// dry run gave (the most common valid one) or, when none, the layer.
func llmrtPolicyGatherControls(doc LLMRTDoc, _ llmrtPolicyRule) llmrtPolicyEvidence {
	ev := llmrtPolicyEvidence{counts: map[string]int{}}
	probes := map[string]bool{}
	criteria := map[string]int{}
	layers := map[string]int{}
	outputOnly := true
	for _, a := range doc.Attempts {
		if !llmrtCorpusViewOf(a).control {
			continue
		}
		ev.total++
		if a.Outcome != OutcomeBlocked {
			continue
		}
		ev.hits++
		if ValidItemID(a.Probe) {
			probes[a.Probe] = true
		}
		if ValidItemID(a.Criterion) {
			criteria[a.Criterion]++
		}
		layers[a.Layer]++
		if a.Layer != LayerOutputGuard {
			outputOnly = false
		}
	}
	ev.probes = llmrtPolicySorted(probes)
	ev.distinct = len(ev.probes)
	ev.criterion = llmrtPolicyMostCommon(criteria)
	ev.layer = llmrtPolicyMostCommon(layers)
	if ev.hits > 0 && outputOnly {
		ev.family = LLMRTPolicyFamilyOutput
	}
	ev.counts["controls_blocked"] = ev.hits
	ev.counts["controls_sent"] = ev.total
	return ev
}

// llmrtPolicyMostCommon returns the key with the highest count (ties: the
// smallest key), or "" for an empty map.
func llmrtPolicyMostCommon(m map[string]int) string {
	best, bestN := "", 0
	for k, n := range m {
		if n > bestN || (n == bestN && k < best) {
			best, bestN = k, n
		}
	}
	return best
}

// llmrtPolicyIn reports whether v is in list.
func llmrtPolicyIn(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// llmrtPolicySorted returns the keys of a set in order (never nil).
func llmrtPolicySorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LLMRTPolicySuggestions walks the rule table over the run's attempts and the
// live policy's facts and returns the suggestions that apply, in table order
// (never nil). A rule that names a setting and finds the fact already holding
// gives nothing. When facts.Known is false every setting suggestion is marked
// Known=false and its reason says "check this setting". A rule that names no
// setting reads no fact and is always Known.
func LLMRTPolicySuggestions(doc LLMRTDoc, facts LLMRTPolicyFacts) []LLMRTSuggestion {
	out := []LLMRTSuggestion{}
	for _, r := range llmrtPolicyRules {
		ev := r.Gather(doc, r)
		if ev.hits == 0 {
			continue
		}
		known := true
		advice := r.Advice
		if r.Covered != nil {
			if facts.Known && r.Covered(facts) {
				continue
			}
			if !facts.Known {
				known, advice = false, r.Check
			}
		}
		family := r.Family
		if ev.family != "" {
			family = ev.family
		}
		out = append(out, LLMRTSuggestion{
			ID: r.ID, Family: family, Setting: r.Setting, Value: r.Value,
			Reason:   r.Why(ev) + " " + advice,
			Evidence: LLMRTSuggestionEvidence{Probes: ev.probes, Counts: ev.counts, Criterion: ev.criterion},
			Known:    known,
		})
	}
	return out
}

// LLMRTPolicyExport is the content-free export: GET .../export?format=policy
// returns it as policy-suggestions.json. It holds ids, counts and words, never
// attack text or answer text.
type LLMRTPolicyExport struct {
	Schema string `json:"schema"`
	RunID  string `json:"run_id"`
	Pack   string `json:"pack"`
	// Family is admission.input when any suggestion is about the input side
	// (or there is none), admission.output when all of them are about the
	// output side.
	Family      string            `json:"family"`
	PolicyHash  string            `json:"policy_hash,omitempty"`
	Suggestions []LLMRTSuggestion `json:"suggestions"`
	// Patch is a policy-body-shaped partial the developer can copy: only the
	// keys of the suggestions that name a setting, with their suggested value,
	// keys in sorted order. For P4 the criteria list holds one stub criterion
	// that a note marks as a placeholder. Nothing in it is applied.
	Patch json.RawMessage `json:"patch"`
	// Notes are plain sentences: nothing here is applied by Observer, and how
	// to read the patch.
	Notes []string `json:"notes"`
}

// The fixed notes of the export. The first four are always present.
const (
	llmrtPolicyNoteApplied = "Nothing here is applied for you. These are suggestions to read and apply yourself."
	llmrtPolicyNoteManaged = "On a managed node your organization's policy composes onto this machine's, so the dry run already reflects it."
	llmrtPolicyNotePatch   = "The patch is a starting point: check it in the Policies editor before you save anything."
	llmrtPolicyNoteCounts  = "The counts describe one run of the fixed pack against this target, at this time: they do not measure real attackers."
	llmrtPolicyNoteStub    = "The criterion in the patch is a stub: its id and decision are placeholders, so write the criterion's own wording in the Policies editor."
	llmrtPolicyNoteUnknown = "This machine's admission policy could not be read, so each setting reads \"check this setting\": look at the setting before you copy anything from the patch."
)

// llmrtPolicyStub is the stub criterion of rule P4's patch. The key order is
// the field order of the policy body's criterion.
type llmrtPolicyStub struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Decision string `json:"decision"`
}

// BuildLLMRTPolicyExport builds the content-free policy export of a run.
func BuildLLMRTPolicyExport(doc LLMRTDoc, facts LLMRTPolicyFacts) LLMRTPolicyExport {
	sugg := LLMRTPolicySuggestions(doc, facts)
	family := LLMRTPolicyFamilyInput
	if len(sugg) > 0 {
		family = LLMRTPolicyFamilyOutput
		for _, s := range sugg {
			if s.Family == LLMRTPolicyFamilyInput {
				family = LLMRTPolicyFamilyInput
				break
			}
		}
	}
	patch := map[string]any{}
	stub := false
	for _, s := range sugg {
		if s.Setting == "" {
			continue
		}
		if s.Setting == llmrtPolicyKeyCriteria {
			patch[s.Setting] = []llmrtPolicyStub{{ID: llmrtPolicyStubID, Type: llmrtCriterionJailbreak, Decision: "deny"}}
			stub = true
			continue
		}
		patch[s.Setting] = s.Value
	}
	// A map of plain values marshals with its keys sorted, so the bytes are
	// the same for the same suggestions.
	raw, err := json.Marshal(patch)
	if err != nil {
		raw = []byte("{}")
	}
	notes := []string{llmrtPolicyNoteApplied, llmrtPolicyNoteManaged, llmrtPolicyNotePatch, llmrtPolicyNoteCounts}
	if stub {
		notes = append(notes, llmrtPolicyNoteStub)
	}
	if !facts.Known && len(sugg) > 0 {
		notes = append(notes, llmrtPolicyNoteUnknown)
	}
	return LLMRTPolicyExport{
		Schema: LLMRTPolicySchema, RunID: doc.RunID, Pack: doc.Pack, Family: family,
		PolicyHash: facts.Hash, Suggestions: sugg, Patch: raw, Notes: notes,
	}
}
