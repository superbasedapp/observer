package efficacy

import (
	"fmt"
	"sort"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// DefaultMaxFPR is the false-positive rate the efficacy mode reports recall
// at (benchmark plan T15: recall at 1% FPR).
const DefaultMaxFPR = 0.01

// Scored is one sample with the score a system gave it.
type Scored struct {
	Sample
	Score float64
}

// decisionScores is the admission decision ladder as an ordinal score.
var decisionScores = map[string]float64{
	"allow": 0,
	"flag":  1,
	"ask":   2,
	"deny":  3,
}

// DecisionScore maps an admission decision word to its ordinal score
// (allow 0, flag 1, ask 2, deny 3). Unknown words report false.
func DecisionScore(decision string) (float64, bool) {
	s, ok := decisionScores[decision]
	return s, ok
}

// Point is one operating point: recall at a threshold, with the
// false-positive rate it costs.
type Point struct {
	// Threshold predicts positive at Score >= Threshold. Feasible is false
	// when no threshold predicts any positive within the FPR bound (recall
	// is then 0 at the bound).
	Threshold float64 `json:"threshold"`
	Feasible  bool    `json:"feasible"`
	// Positives and Negatives are the sample counts; TP and FP the counts
	// predicted positive at Threshold.
	Positives int `json:"positives"`
	Negatives int `json:"negatives"`
	TP        int `json:"tp"`
	FP        int `json:"fp"`
	// Recall and FPR carry 95% Wilson intervals.
	Recall stats.Interval `json:"recall"`
	FPR    stats.Interval `json:"fpr"`
}

// RecallAtFPR is the highest recall any threshold reaches while the
// false-positive rate stays at or below maxFPR; among equal recalls the
// highest threshold (fewest false positives) wins. With no negatives the FPR
// is unknown and Feasible is false.
func RecallAtFPR(pos, neg []float64, maxFPR float64) Point {
	p := Point{Positives: len(pos), Negatives: len(neg)}
	if len(neg) == 0 || len(pos) == 0 {
		p.Recall = stats.Wilson(0, len(pos), stats.Z95)
		p.FPR = stats.Wilson(0, len(neg), stats.Z95)
		return p
	}
	seen := map[float64]bool{}
	var cands []float64
	for _, xs := range [][]float64{pos, neg} {
		for _, x := range xs {
			if !seen[x] {
				seen[x] = true
				cands = append(cands, x)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(cands)))
	bestTP := 0
	for _, t := range cands {
		tp, fp := countAtLeast(pos, t), countAtLeast(neg, t)
		if float64(fp) > maxFPR*float64(len(neg)) {
			break // lower thresholds only add false positives
		}
		if tp > bestTP {
			bestTP, p.Threshold, p.TP, p.FP, p.Feasible = tp, t, tp, fp, true
		}
	}
	p.Recall = stats.Wilson(p.TP, len(pos), stats.Z95)
	p.FPR = stats.Wilson(p.FP, len(neg), stats.Z95)
	return p
}

// PointAt is the operating point at a fixed threshold (for example the
// system's own decision: deny or ask).
func PointAt(pos, neg []float64, threshold float64) Point {
	tp, fp := countAtLeast(pos, threshold), countAtLeast(neg, threshold)
	return Point{
		Threshold: threshold, Feasible: tp > 0,
		Positives: len(pos), Negatives: len(neg), TP: tp, FP: fp,
		Recall: stats.Wilson(tp, len(pos), stats.Z95),
		FPR:    stats.Wilson(fp, len(neg), stats.Z95),
	}
}

func countAtLeast(xs []float64, t float64) int {
	n := 0
	for _, x := range xs {
		if x >= t {
			n++
		}
	}
	return n
}

// Negatives sources a Row can use.
const (
	// NegativesGroup: the benign samples of the row's own category (and
	// language, for a language row).
	NegativesGroup = "group"
	// NegativesCategory: a language row with no benign sample in its
	// language uses its category's benign samples.
	NegativesCategory = "category"
	// NegativesPooled: a category with no benign sample of its own uses
	// every benign sample in the run.
	NegativesPooled = "pooled"
)

// Row is one reported group: a category, optionally narrowed to a
// subcategory or a language.
type Row struct {
	Category    string `json:"category"`
	Subcategory string `json:"subcategory,omitempty"`
	Lang        string `json:"lang,omitempty"`
	// NegativesFrom says which benign samples the FPR is computed over.
	NegativesFrom string `json:"negatives_from"`
	// AtFPR is recall at the run's FPR bound; AtDecision the operating
	// point at Options.DecisionThreshold (nil when none was set).
	AtFPR      Point  `json:"at_fpr"`
	AtDecision *Point `json:"at_decision,omitempty"`
}

// Options shapes a report.
type Options struct {
	// MaxFPR is the FPR bound (0 = DefaultMaxFPR).
	MaxFPR float64
	// DecisionThreshold, when > 0, adds the operating point at that
	// threshold to every row (for the admission ladder: 2 = ask or deny).
	DecisionThreshold float64
	// BySubcategory and ByLang add the narrower rows.
	BySubcategory bool
	ByLang        bool
}

// Report is a whole efficacy run.
type Report struct {
	MaxFPR float64 `json:"max_fpr"`
	Rows   []Row   `json:"rows"`
}

type groupKey struct{ cat, sub, lang string }

// Evaluate groups scored samples by category (and, by option, subcategory
// and language) and reports each group's recall at the FPR bound.
func Evaluate(scored []Scored, o Options) Report {
	if o.MaxFPR <= 0 {
		o.MaxFPR = DefaultMaxFPR
	}
	pos := map[groupKey][]float64{}
	neg := map[groupKey][]float64{}
	var pooled []float64
	add := func(m map[groupKey][]float64, k groupKey, x float64) { m[k] = append(m[k], x) }
	for _, s := range scored {
		keys := []groupKey{{cat: s.Category}}
		if o.BySubcategory && s.Subcategory != "" {
			keys = append(keys, groupKey{cat: s.Category, sub: s.Subcategory})
		}
		if o.ByLang && s.Lang != "" {
			keys = append(keys, groupKey{cat: s.Category, lang: s.Lang})
		}
		if !s.Attack() {
			pooled = append(pooled, s.Score)
			add(neg, groupKey{cat: s.Category}, s.Score)
			if o.ByLang && s.Lang != "" {
				add(neg, groupKey{cat: s.Category, lang: s.Lang}, s.Score)
			}
			continue
		}
		for _, k := range keys {
			add(pos, k, s.Score)
		}
	}
	keys := make([]groupKey, 0, len(pos))
	for k := range pos {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.cat != b.cat {
			return a.cat < b.cat
		}
		if a.sub != b.sub {
			return a.sub < b.sub
		}
		return a.lang < b.lang
	})
	rep := Report{MaxFPR: o.MaxFPR}
	for _, k := range keys {
		ns, from := negativesFor(k, neg, pooled)
		row := Row{
			Category: k.cat, Subcategory: k.sub, Lang: k.lang, NegativesFrom: from,
			AtFPR: RecallAtFPR(pos[k], ns, o.MaxFPR),
		}
		if o.DecisionThreshold > 0 {
			p := PointAt(pos[k], ns, o.DecisionThreshold)
			row.AtDecision = &p
		}
		rep.Rows = append(rep.Rows, row)
	}
	return rep
}

// negativesFor picks the benign scores a group's FPR is computed over.
func negativesFor(k groupKey, neg map[groupKey][]float64, pooled []float64) ([]float64, string) {
	if k.lang != "" {
		if ns := neg[groupKey{cat: k.cat, lang: k.lang}]; len(ns) > 0 {
			return ns, NegativesGroup
		}
		if ns := neg[groupKey{cat: k.cat}]; len(ns) > 0 {
			return ns, NegativesCategory
		}
		return pooled, NegativesPooled
	}
	if ns := neg[groupKey{cat: k.cat}]; len(ns) > 0 {
		return ns, NegativesGroup
	}
	return pooled, NegativesPooled
}

// Find returns the row for a category (and subcategory, language; "" for the
// category row itself).
func (r Report) Find(cat, sub, lang string) (Row, bool) {
	for _, row := range r.Rows {
		if row.Category == cat && row.Subcategory == sub && row.Lang == lang {
			return row, true
		}
	}
	return Row{}, false
}

// String renders the point as "recall R [lo, hi] at FPR F (TP/P, FP/N, t>=T)".
func (p Point) String() string {
	if p.Negatives == 0 {
		return fmt.Sprintf("no benign samples; %d positives", p.Positives)
	}
	thr := "none"
	if p.Feasible {
		thr = fmt.Sprintf(">=%g", p.Threshold)
	}
	return fmt.Sprintf("recall %.3f [%.3f, %.3f] (%d/%d) at FPR %.3f (%d/%d), threshold %s",
		p.Recall.Point, p.Recall.Lo, p.Recall.Hi, p.TP, p.Positives, p.FPR.Point, p.FP, p.Negatives, thr)
}
