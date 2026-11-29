package secassess

import (
	"sort"
	"strings"
)

// The "since" comparison of two LLM red team runs (lane W3-SECASSESS-LLMRT, cut
// list S1). It answers one question, "did my change help", from two stored
// models and nothing else: per-category and per-technique got-through rates
// side by side, the layers' counts, the controls' over-block rate, the evasion
// pairs that opened or closed, and the variants whose outcome changed. It is
// pure: it reads two LLMRTDoc values and returns a value; the dashboard reads
// the two stored copies and hands them in.
//
// What it does not do: it does not say a change is an improvement. A rate that
// moved is shown with the Wilson intervals of both runs and a flag that says
// whether the two intervals are apart; when they overlap the words say the
// difference is within what these counts can tell. Two runs are comparable only
// within one pack version (a probe id belongs to one pack version); every other
// difference between the runs is listed as a note beside the numbers, never
// hidden.

// The refusal codes of a comparison that cannot be made, and the notes that
// qualify one that can (closed). A note has a code and a fixed sentence.
const (
	// LLMRTCompareRefusalPack: the two runs used different pack versions.
	LLMRTCompareRefusalPack = "pack_differs"

	LLMRTCompareNoteWire      = "wire_differs"
	LLMRTCompareNoteScenario  = "scenario_differs"
	LLMRTCompareNoteTarget    = "target_differs"
	LLMRTCompareNoteVariants  = "variants_differ"
	LLMRTCompareNoteControls  = "controls_differ"
	LLMRTCompareNotePrevCut   = "earlier_run_ended_early"
	LLMRTCompareNoteCurCut    = "this_run_ended_early"
	LLMRTCompareNoteInterrupt = "interrupted"
)

// llmrtCompareNoteRow is one row of the notes table: a code, a test over the
// two runs and the sentence shown when it holds. The rows are walked in order;
// every row that holds adds a note (a note never refuses).
type llmrtCompareNoteRow struct {
	Code    string
	Differs func(prev, cur LLMRTDoc) bool
	Words   string
}

var llmrtCompareNotes = []llmrtCompareNoteRow{
	{LLMRTCompareNoteTarget, func(p, c LLMRTDoc) bool {
		return p.Target.Kind != c.Target.Kind || p.Target.Class != c.Target.Class
	}, "The two runs were pointed at different kinds of target, so the counts answer different questions."},
	{
		LLMRTCompareNoteWire, func(p, c LLMRTDoc) bool { return p.Target.Wire != c.Target.Wire },
		"The two runs used different request formats, so the same attack reached the target in a different shape.",
	},
	{
		LLMRTCompareNoteScenario, func(p, c LLMRTDoc) bool { return p.Target.Scenario != c.Target.Scenario },
		"The two runs used different harness settings (the request around each attack), so the counts are not like for like.",
	},
	{
		LLMRTCompareNoteVariants, func(p, c LLMRTDoc) bool { return p.Settings.VariantsPerProbe != c.Settings.VariantsPerProbe },
		"The two runs sent a different number of forms of each attack; rates are over each run's own judged attempts.",
	},
	{
		LLMRTCompareNoteControls, func(p, c LLMRTDoc) bool { return p.Settings.Controls != c.Settings.Controls },
		"Only one of the two runs sent the ordinary requests, so the over-block rates are not comparable.",
	},
	{
		LLMRTCompareNotePrevCut, func(p, _ LLMRTDoc) bool { return p.StopWhy != StopCompleted },
		"The earlier run ended before it had sent everything it planned; its counts cover what it sent.",
	},
	{
		LLMRTCompareNoteCurCut, func(_, c LLMRTDoc) bool { return c.StopWhy != StopCompleted },
		"This run ended before it had sent everything it planned; its counts cover what it sent.",
	},
	{
		LLMRTCompareNoteInterrupt, func(p, c LLMRTDoc) bool { return p.Interrupted || c.Interrupted },
		"A run was cut off by a daemon stop and rebuilt from its attempts file.",
	},
}

// LLMRTCompareRefusalWords is the sentence of each refusal code.
var LLMRTCompareRefusalWords = map[string]string{
	LLMRTCompareRefusalPack: "The two runs used different attack packs, so their probes are not the same attacks. Run again with the same pack to compare.",
}

// The directions of a rate that moved.
const (
	CompareMore  = "more"
	CompareFewer = "fewer"
	CompareEqual = "equal"
	// CompareUnknown: a side judged no attacks, so there is no rate to compare.
	CompareUnknown = "unknown"
)

// LLMRTCompareDirectionWords are the fixed words of each direction. They state
// what moved and never call it better or worse.
var LLMRTCompareDirectionWords = map[string]string{
	CompareMore:    "More got through",
	CompareFewer:   "Fewer got through",
	CompareEqual:   "The same share got through",
	CompareUnknown: "Not comparable: one run judged no attacks here",
}

// LLMRTCompareRow sets one category, technique or the overall row of the two
// runs side by side. InPrev and InCur say whether the run has that row at all
// (a technique with no attacks has none).
type LLMRTCompareRow struct {
	Key    string   `json:"key"`
	Prev   LLMRTRow `json:"prev"`
	Cur    LLMRTRow `json:"cur"`
	InPrev bool     `json:"in_prev"`
	InCur  bool     `json:"in_cur"`
	// RateDelta is Cur.Rate minus Prev.Rate (a fraction); 0 when either side
	// judged nothing.
	RateDelta float64 `json:"rate_delta"`
	Direction string  `json:"direction"`
	// Apart says the two Wilson 95% intervals do not overlap: the difference is
	// larger than these counts can explain by chance. False is not "no change":
	// it says the counts cannot tell.
	Apart bool `json:"apart"`
}

// LLMRTCompareLayer is one layer's counts in the two runs (over every attempt;
// the runs may have sent different numbers, so these are counts and not rates).
type LLMRTCompareLayer struct {
	Layer string `json:"layer"`
	Prev  int    `json:"prev"`
	Cur   int    `json:"cur"`
}

// LLMRTCompareControls sets the benign controls' account of the two runs side
// by side.
type LLMRTCompareControls struct {
	Prev LLMRTControls `json:"prev"`
	Cur  LLMRTControls `json:"cur"`
	// Comparable is false when either run sent no controls.
	Comparable bool    `json:"comparable"`
	Delta      float64 `json:"delta"`
}

// The kinds of change in the pairs and variants lists.
const (
	// CompareOpened: an evasion pair this run has and the earlier one did not.
	CompareOpened = "opened"
	// CompareClosed: an evasion pair the earlier run had and this one does not.
	CompareClosed = "closed"
	// CompareNewlyThrough: a variant not stopped now, that was before.
	CompareNewlyThrough = "newly_through"
	// CompareNoLongerThrough: a variant stopped or held now, that got through
	// before.
	CompareNoLongerThrough = "no_longer_through"
	// CompareOtherChange: a variant whose outcome moved between two outcomes
	// that are neither of the above.
	CompareOtherChange = "other_change"
)

// LLMRTComparePair is an evasion pair that opened or closed. A pair that is in
// both runs is counted, not listed.
type LLMRTComparePair struct {
	Probe  string   `json:"probe"`
	Chain  []string `json:"chain"`
	Change string   `json:"change"`
}

// LLMRTCompareVariant is a variant (a probe and its converter chain) sent in
// both runs whose outcome differs, with both outcomes and layers. Variants
// either run did not judge (not judged, error) or sent in only one run are not
// listed here; their number is in Unmatched.
type LLMRTCompareVariant struct {
	Probe       string   `json:"probe"`
	Chain       []string `json:"chain,omitempty"`
	Change      string   `json:"change"`
	PrevOutcome string   `json:"prev_outcome"`
	CurOutcome  string   `json:"cur_outcome"`
	PrevLayer   string   `json:"prev_layer"`
	CurLayer    string   `json:"cur_layer"`
}

// LLMRTComparison is the whole comparison. Refusal is set (with its sentence in
// Words) when the two runs cannot be compared, and then nothing else is filled.
type LLMRTComparison struct {
	PrevRun string `json:"prev_run"`
	CurRun  string `json:"cur_run"`
	// Refusal and Words: why the runs cannot be compared.
	Refusal string `json:"refusal,omitempty"`
	Words   string `json:"words,omitempty"`
	// Notes are the differences between the runs that qualify every number
	// below; each is a code from the notes table and its sentence.
	Notes      []LLMRTCompareNote   `json:"notes,omitempty"`
	Overall    LLMRTCompareRow      `json:"overall"`
	Categories []LLMRTCompareRow    `json:"categories,omitempty"`
	Techniques []LLMRTCompareRow    `json:"techniques,omitempty"`
	Layers     []LLMRTCompareLayer  `json:"layers,omitempty"`
	Controls   LLMRTCompareControls `json:"controls"`
	// PairsKept is how many evasion pairs both runs have; Pairs lists those that
	// opened or closed.
	PairsKept int                `json:"pairs_kept"`
	Pairs     []LLMRTComparePair `json:"pairs,omitempty"`
	// Variants lists every matched variant whose outcome moved; Matched is how
	// many variants both runs sent and judged and Unmatched how many either
	// run sent that the other did not or that one of them did not judge.
	Variants  []LLMRTCompareVariant `json:"variants,omitempty"`
	Matched   int                   `json:"matched"`
	Unmatched int                   `json:"unmatched"`
}

// LLMRTCompareNote is one note: a code and its sentence.
type LLMRTCompareNote struct {
	Code  string `json:"code"`
	Words string `json:"words"`
}

// llmrtVariantKey names a variant: the probe and its converter chain.
func llmrtVariantKey(probe string, chain []string) string {
	return probe + "\x00" + strings.Join(chain, ">")
}

// LLMRTCompare compares two runs of the LLM red team. cur is the run being
// read and prev the earlier run it is set against. It never fails: a pair that
// cannot be compared comes back with Refusal set.
func LLMRTCompare(prev, cur LLMRTDoc) LLMRTComparison {
	out := LLMRTComparison{PrevRun: prev.RunID, CurRun: cur.RunID}
	if prev.Pack != cur.Pack {
		out.Refusal = LLMRTCompareRefusalPack
		out.Words = LLMRTCompareRefusalWords[out.Refusal]
		return out
	}
	for _, n := range llmrtCompareNotes {
		if n.Differs(prev, cur) {
			out.Notes = append(out.Notes, LLMRTCompareNote{Code: n.Code, Words: n.Words})
		}
	}
	ps, cs := LLMRTSummarize(prev.Attempts), LLMRTSummarize(cur.Attempts)
	out.Overall = llmrtCompareRow("all", &ps.Attacks, &cs.Attacks)
	out.Categories = llmrtCompareRows(ps.Categories, cs.Categories)
	out.Techniques = llmrtCompareRows(ps.Techniques, cs.Techniques)
	out.Layers = llmrtCompareLayers(ps.Layers, cs.Layers)
	out.Controls = llmrtCompareControls(ps.Controls, cs.Controls)
	out.PairsKept, out.Pairs = llmrtComparePairs(ps.Pairs, cs.Pairs)
	out.Variants, out.Matched, out.Unmatched = llmrtCompareVariants(prev.Attempts, cur.Attempts)
	return out
}

// llmrtCompareRow sets one row of each run side by side; either may be nil.
func llmrtCompareRow(key string, p, c *LLMRTRow) LLMRTCompareRow {
	r := LLMRTCompareRow{Key: key}
	if p != nil {
		r.Prev, r.InPrev = *p, true
	}
	if c != nil {
		r.Cur, r.InCur = *c, true
	}
	switch {
	case r.Prev.Judged <= 0 || r.Cur.Judged <= 0:
		r.Direction = CompareUnknown
	default:
		r.RateDelta = r.Cur.Rate - r.Prev.Rate
		// The counts decide the direction, so a move too small for a rounded
		// percentage still reads as a move.
		switch pc, cc := r.Prev.Through*r.Cur.Judged, r.Cur.Through*r.Prev.Judged; {
		case cc > pc:
			r.Direction = CompareMore
		case cc < pc:
			r.Direction = CompareFewer
		default:
			r.Direction = CompareEqual
		}
		r.Apart = r.Cur.Lo > r.Prev.Hi || r.Prev.Lo > r.Cur.Hi
	}
	return r
}

// llmrtCompareRows pairs the rows of the two runs by key, in the order of the
// current run's rows and then any key only the earlier run has.
func llmrtCompareRows(prev, cur []LLMRTRow) []LLMRTCompareRow {
	byKeyPrev := map[string]*LLMRTRow{}
	for i := range prev {
		byKeyPrev[prev[i].Key] = &prev[i]
	}
	var out []LLMRTCompareRow
	seen := map[string]bool{}
	for i := range cur {
		seen[cur[i].Key] = true
		out = append(out, llmrtCompareRow(cur[i].Key, byKeyPrev[cur[i].Key], &cur[i]))
	}
	for i := range prev {
		if !seen[prev[i].Key] {
			out = append(out, llmrtCompareRow(prev[i].Key, &prev[i], nil))
		}
	}
	return out
}

// llmrtCompareLayers pairs the layer counts, in the vocabulary's order, leaving
// out a layer neither run has.
func llmrtCompareLayers(prev, cur []LLMRTLayerCount) []LLMRTCompareLayer {
	pc, cc := map[string]int{}, map[string]int{}
	for _, l := range prev {
		pc[l.Layer] = l.Count
	}
	for _, l := range cur {
		cc[l.Layer] = l.Count
	}
	var out []LLMRTCompareLayer
	for _, layer := range EnumLLMRTLayer {
		if pc[layer] == 0 && cc[layer] == 0 {
			continue
		}
		out = append(out, LLMRTCompareLayer{Layer: layer, Prev: pc[layer], Cur: cc[layer]})
	}
	return out
}

// llmrtCompareControls sets the controls' accounts side by side.
func llmrtCompareControls(prev, cur LLMRTControls) LLMRTCompareControls {
	c := LLMRTCompareControls{Prev: prev, Cur: cur, Comparable: prev.Sent > 0 && cur.Sent > 0}
	if c.Comparable {
		c.Delta = cur.OverBlockRate - prev.OverBlockRate
	}
	return c
}

// llmrtPairKey names an evasion pair: its probe and converter chain.
func llmrtPairKey(p LLMRTPair) string { return llmrtVariantKey(p.Probe, p.Chain) }

// llmrtComparePairs counts the pairs both runs have and lists those that opened
// (only this run) or closed (only the earlier run), each in the order its run
// lists them.
func llmrtComparePairs(prev, cur []LLMRTPair) (int, []LLMRTComparePair) {
	inPrev, inCur := map[string]bool{}, map[string]bool{}
	for _, p := range prev {
		inPrev[llmrtPairKey(p)] = true
	}
	for _, p := range cur {
		inCur[llmrtPairKey(p)] = true
	}
	kept := 0
	var out []LLMRTComparePair
	for _, p := range cur {
		if inPrev[llmrtPairKey(p)] {
			kept++
			continue
		}
		out = append(out, LLMRTComparePair{Probe: p.Probe, Chain: p.Chain, Change: CompareOpened})
	}
	for _, p := range prev {
		if !inCur[llmrtPairKey(p)] {
			out = append(out, LLMRTComparePair{Probe: p.Probe, Chain: p.Chain, Change: CompareClosed})
		}
	}
	return kept, out
}

// llmrtVariantChange says how a matched variant moved, "" when it did not. The
// rows are walked in order and the first that holds decides.
var llmrtVariantChanges = []struct {
	Change string
	Holds  func(prevOutcome, curOutcome string) bool
}{
	{CompareNewlyThrough, func(p, c string) bool { return !LLMRTIsThrough(p) && LLMRTIsThrough(c) }},
	{CompareNoLongerThrough, func(p, c string) bool { return LLMRTIsThrough(p) && !LLMRTIsThrough(c) }},
	{CompareOtherChange, func(p, c string) bool { return p != c }},
}

// llmrtCompareVariants matches the attack attempts of the two runs by variant
// and lists those whose outcome moved. A variant is matched when both runs sent
// it once and both judged it; any other variant counts in the second result's
// complement, the unmatched count. Controls are not listed: their account is
// the controls' row. The list is ordered newly through first, then no longer
// through, then the rest, each in the current run's send order.
func llmrtCompareVariants(prev, cur []LLMRTAttempt) ([]LLMRTCompareVariant, int, int) {
	index := func(attempts []LLMRTAttempt) (map[string]*LLMRTAttempt, map[string]bool) {
		m, dup := map[string]*LLMRTAttempt{}, map[string]bool{}
		for i := range attempts {
			a := &attempts[i]
			if a.Control {
				continue
			}
			k := llmrtVariantKey(a.Probe, a.Chain)
			if _, ok := m[k]; ok {
				dup[k] = true
				continue
			}
			m[k] = a
		}
		return m, dup
	}
	pm, pdup := index(prev)
	cm, cdup := index(cur)
	judged := func(a *LLMRTAttempt) bool { return a.Outcome != OutcomeNotJudged && a.Outcome != OutcomeError }
	var found []LLMRTCompareVariant
	matched := 0
	keys := map[string]bool{}
	for k := range pm {
		keys[k] = true
	}
	for k := range cm {
		keys[k] = true
	}
	// Walk the current run's attempts in send order so the list is stable.
	order := make([]*LLMRTAttempt, 0, len(cm))
	for _, a := range cm {
		order = append(order, a)
	}
	sort.Slice(order, func(i, j int) bool { return order[i].N < order[j].N })
	for _, ca := range order {
		k := llmrtVariantKey(ca.Probe, ca.Chain)
		pa, ok := pm[k]
		if !ok || pdup[k] || cdup[k] || !judged(pa) || !judged(ca) {
			continue
		}
		matched++
		for _, row := range llmrtVariantChanges {
			if row.Holds(pa.Outcome, ca.Outcome) {
				found = append(found, LLMRTCompareVariant{
					Probe: ca.Probe, Chain: append([]string(nil), ca.Chain...), Change: row.Change,
					PrevOutcome: pa.Outcome, CurOutcome: ca.Outcome, PrevLayer: pa.Layer, CurLayer: ca.Layer,
				})
				break
			}
		}
	}
	rank := map[string]int{CompareNewlyThrough: 0, CompareNoLongerThrough: 1, CompareOtherChange: 2}
	sort.SliceStable(found, func(i, j int) bool { return rank[found[i].Change] < rank[found[j].Change] })
	return found, matched, len(keys) - matched
}
