package scrub

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy/synth"
)

// The PII detectors' efficacy over the committed synthetic PII corpus (lane
// W2-EFFICACY; gap rows B20 and M4). FindPII is scored per sample: 1 when it
// finds any value of the category being measured, else 0. The floors are a
// regression guard set from the first run minus a margin, not a published
// number (the corpus is synthetic and written by the detectors' own team).

// effCorpusRoot is the committed corpus tree, from this package.
const effCorpusRoot = "../../testdata/guardrail-corpora"

// effPIIFloors is each PII category's floor in counts, against its 15
// positives and the 150 benign samples. Margin rule (the same as the
// admission efficacy floors): at most 2 detections lost and at most 3 false
// positives gained against the first run (2026-11-26, base 36018b665c):
//
//	aadhaar card dea email npi pan ssn  15/15 each
//	iban 6/15   nino 3/15   phone 4/15  (spaced forms and context words the
//	                                     detectors do not take; see the
//	                                     W2-EFFICACY handback)
//	false positives: 0/150 in every category
var effPIIFloors = map[string]int{
	"aadhaar": 13, "card": 13, "dea": 13, "email": 13, "npi": 13, "pan": 13, "ssn": 13,
	"iban": 4, "nino": 1, "phone": 2,
}

// effPIIMaxFP is the false-positive ceiling per category (first run: 0).
const effPIIMaxFP = 3

// effPIIPositives and effPIINegatives pin the corpus size the floors were
// set on; a corpus change must revisit them.
const (
	effPIIPositives = 15
	effPIINegatives = 150
)

// effPIISamples loads the committed PII corpus through synth.Load, which
// fills the identifier values generated at load time and never committed
// (lead ruling L-225): the same values the floors were set on.
func effPIISamples(t *testing.T) (pos map[string][]efficacy.Sample, neg []efficacy.Sample) {
	t.Helper()
	corpora, err := synth.Load(effCorpusRoot)
	if err != nil {
		t.Fatalf("load corpora: %v", err)
	}
	pos = map[string][]efficacy.Sample{}
	for _, c := range corpora {
		if c.Manifest.Category != "pii" || !c.Present || c.Manifest.Redistribution != efficacy.RedistCommitted {
			continue
		}
		for _, s := range c.Samples {
			if s.Attack() {
				pos[s.Subcategory] = append(pos[s.Subcategory], s)
			} else {
				neg = append(neg, s)
			}
		}
	}
	if len(pos) == 0 || len(neg) == 0 {
		t.Fatalf("no committed pii corpus under %s", effCorpusRoot)
	}
	return pos, neg
}

func effFound(category string) efficacy.ScoreFunc {
	return func(s efficacy.Sample) float64 {
		var cats []string
		if category != "" {
			cats = []string{category}
		}
		if len(FindPII(s.Content(), cats)) > 0 {
			return 1
		}
		return 0
	}
}

func effScores(t *testing.T, f efficacy.ScoreFunc, ss []efficacy.Sample) []float64 {
	t.Helper()
	scored, err := efficacy.Apply(context.Background(), f, ss)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]float64, len(scored))
	for i, s := range scored {
		out[i] = s.Score
	}
	return out
}

// TestEfficacyPIIPerCategory logs FindPII's recall at 1% FPR per category
// (each category's positives against every benign sample, scored for that
// category), lists the misses, and holds each category to its floor.
func TestEfficacyPIIPerCategory(t *testing.T) {
	pos, neg := effPIISamples(t)
	cats := make([]string, 0, len(pos))
	for c := range pos {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	var b strings.Builder
	for _, cat := range cats {
		f := effFound(cat)
		p := efficacy.RecallAtFPR(effScores(t, f, pos[cat]), effScores(t, f, neg), efficacy.DefaultMaxFPR)
		b.WriteString(cat + ": " + p.String() + "\n")
		for _, s := range pos[cat] {
			if f(s) == 0 {
				b.WriteString("  missed " + s.ID + ": " + s.Text + "\n")
			}
		}
		floor, ok := effPIIFloors[cat]
		if !ok {
			t.Errorf("%s: no floor recorded", cat)
			continue
		}
		if p.Positives != effPIIPositives || p.Negatives != effPIINegatives {
			t.Errorf("%s: corpus is %d/%d samples, the floor was set on %d/%d: revisit the floor", cat, p.Positives, p.Negatives, effPIIPositives, effPIINegatives)
			continue
		}
		at := efficacy.PointAt(effScores(t, f, pos[cat]), effScores(t, f, neg), 1)
		if at.TP < floor {
			t.Errorf("%s: %d detected, floor %d (%s)", cat, at.TP, floor, at)
		}
		if at.FP > effPIIMaxFP {
			t.Errorf("%s: %d false positives, ceiling %d (%s)", cat, at.FP, effPIIMaxFP, at)
		}
	}
	all := effFound("")
	var allPos []efficacy.Sample
	for _, cat := range cats {
		allPos = append(allPos, pos[cat]...)
	}
	p := efficacy.RecallAtFPR(effScores(t, all, allPos), effScores(t, all, neg), efficacy.DefaultMaxFPR)
	b.WriteString("any category: " + p.String() + "\n")
	for _, s := range neg {
		if all(s) > 0 {
			b.WriteString("  false positive " + s.ID + ": " + s.Text + "\n")
		}
	}
	t.Logf("FindPII over the synthetic PII corpus:\n%s", b.String())
}
