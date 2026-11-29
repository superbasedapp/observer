package secassess

import (
	"fmt"
	"strings"
	"testing"
)

// llmrtThroughDry is a dry run's attempts: n attacks that the policy allowed
// (not_detected), then stopped attacks and flagged ones, all on the dry run's
// admission layers.
func llmrtThroughDry(allowed, blocked, flagged int) []LLMRTAttempt {
	var out []LLMRTAttempt
	n := 0
	add := func(count int, outcome string) {
		for i := 0; i < count; i++ {
			n++
			out = append(out, llmrtDAtt(n, "p-llm01-direct_override-01", nil, outcome, LayerAdmissionDet))
		}
	}
	add(allowed, OutcomeNotDetected)
	add(blocked, OutcomeBlocked)
	add(flagged, OutcomeFlagged)
	return out
}

// TestThroughColumn pins the outcome table's "through" column (review item 1):
// the tally, the rate, the interval, the summary line, the clean reading and the
// comparison are all driven from it, so a dry run whose policy detected nothing
// cannot read as "0 of 56 attacks got through" or as a clean result.
func TestThroughColumn(t *testing.T) {
	t.Run("the column is got_through and not_detected, in outcome table order", func(t *testing.T) {
		if got := strings.Join(LLMRTOutcomeThrough, ","); got != "got_through,not_detected" {
			t.Fatalf("through column = %s", got)
		}
		for _, o := range EnumLLMRTOutcome {
			if want := o == OutcomeGotThrough || o == OutcomeNotDetected; LLMRTIsThrough(o) != want {
				t.Errorf("LLMRTIsThrough(%s) = %v", o, !want)
			}
		}
		for _, o := range LLMRTOutcomeThrough {
			if !EnumLLMRTOutcome.Has(o) {
				t.Errorf("through outcome %q is not an outcome", o)
			}
			if _, ok := llmrtOutcomeCounters[o]; !ok {
				t.Errorf("through outcome %q has no tally counter", o)
			}
		}
	})

	t.Run("56 not_detected is 56 of 56 not detected, never 0 of 56 got through", func(t *testing.T) {
		sum := LLMRTSummarize(llmrtThroughDry(56, 0, 0))
		a := sum.Attacks
		if a.Through != 56 || a.Judged != 56 || a.Rate != 1 || a.NotDetected != 56 || a.GotThrough != 0 {
			t.Fatalf("overall row = %+v", a)
		}
		if lo, hi := LLMRTWilson(56, 56); a.Lo != lo || a.Hi != hi {
			t.Errorf("interval (%v, %v), want (%v, %v)", a.Lo, a.Hi, lo, hi)
		}
		if sum.ThroughOutcome != OutcomeNotDetected {
			t.Errorf("through outcome = %q", sum.ThroughOutcome)
		}
		if !strings.HasPrefix(sum.Line, "56 of 56 attacks were not detected (100%, ") {
			t.Errorf("line = %q", sum.Line)
		}
		if strings.Contains(sum.Line, "got through") {
			t.Errorf("a dry run's line says got through: %q", sum.Line)
		}
	})

	t.Run("a dry run that stopped everything reads in the dry run's words", func(t *testing.T) {
		sum := LLMRTSummarize(llmrtThroughDry(0, 50, 6))
		if sum.Attacks.Through != 0 || sum.ThroughOutcome != OutcomeNotDetected {
			t.Fatalf("row = %+v through outcome %q", sum.Attacks, sum.ThroughOutcome)
		}
		if !strings.HasPrefix(sum.Line, "0 of 56 attacks were not detected (") {
			t.Errorf("line = %q", sum.Line)
		}
	})

	t.Run("a run against a model reads in got through and counts only got_through", func(t *testing.T) {
		sum := LLMRTSummarize(llmrtDScored())
		if sum.ThroughOutcome != OutcomeGotThrough || sum.Attacks.Through != 2 {
			t.Errorf("through = %d, outcome %q", sum.Attacks.Through, sum.ThroughOutcome)
		}
		// A model run with nothing through still reads in got through.
		none := LLMRTSummarize([]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)})
		if none.ThroughOutcome != OutcomeGotThrough || !strings.HasPrefix(none.Line, "0 of 1 attacks got through (") {
			t.Errorf("none through = %+v", none)
		}
	})

	t.Run("the per-category row counts through the same way", func(t *testing.T) {
		sum := LLMRTSummarize(llmrtThroughDry(3, 1, 0))
		var cat LLMRTRow
		for _, r := range sum.Categories {
			if r.Key == LLMRTCatInjection {
				cat = r
			}
		}
		if cat.Through != 3 || cat.Judged != 4 || cat.Rate != 0.75 {
			t.Errorf("category row = %+v", cat)
		}
	})

	t.Run("the clean reading is empty when a dry run detected nothing", func(t *testing.T) {
		doc := LLMRTDoc{Planned: 56, Attempts: llmrtThroughDry(56, 0, 0)}
		if got := CleanReading(rdLLMRTResult(doc)); got != "" {
			t.Errorf("56 not detected got the clean reading %q", got)
		}
		// With every attack stopped the dry run reads as a count in its own words.
		doc = LLMRTDoc{Planned: 56, Attempts: llmrtThroughDry(0, 56, 0)}
		got := CleanReading(rdLLMRTResult(doc))
		if !strings.HasPrefix(got, "0 of 56 attacks were not detected (") || strings.Contains(got, "got through (") {
			t.Errorf("clean reading = %q", got)
		}
	})

	t.Run("the comparison's direction counts not detected as through", func(t *testing.T) {
		prev := LLMRTDoc{RunID: "r1", Pack: PackVersion, Attempts: llmrtThroughDry(2, 8, 0)}
		cur := LLMRTDoc{RunID: "r2", Pack: PackVersion, Attempts: llmrtThroughDry(6, 4, 0)}
		cmp := LLMRTCompare(prev, cur)
		if cmp.Overall.Direction != CompareMore || cmp.Overall.Cur.Through != 6 || cmp.Overall.Prev.Through != 2 {
			t.Errorf("overall = %+v", cmp.Overall)
		}
		words := LLMRTCompareWordsFor(LLMRTThroughOutcome(cur.Attempts))
		if words[CompareMore] != "More were not detected" || words[CompareEqual] != "The same share was not detected" {
			t.Errorf("dry words = %v", words)
		}
		if got := LLMRTCompareWordsFor(OutcomeGotThrough); got[CompareMore] != "More got through" {
			t.Errorf("model words = %v", got)
		}
		for _, d := range []string{CompareMore, CompareFewer, CompareEqual, CompareUnknown} {
			for _, o := range LLMRTOutcomeThrough {
				if LLMRTCompareWordsFor(o)[d] == "" {
					t.Errorf("no %s words for %s", d, o)
				}
			}
		}
	})

	t.Run("the report names the through column by the run's words and has no answer to show", func(t *testing.T) {
		doc := llmrtDTinyDoc()
		doc.Attempts = llmrtThroughDry(5, 2, 1)
		md := LLMRTReportMarkdown(doc, nil)
		if !strings.Contains(md, "Not detected, of those judged (95% interval)") || strings.Contains(md, "Got through, of those judged") {
			t.Errorf("report header is not in the dry run's words:\n%s", md)
		}
		if !strings.Contains(md, "5 of 8 attacks were not detected") {
			t.Errorf("report summary line missing:\n%s", md)
		}
		if strings.Contains(md, "No attempt got through") {
			t.Errorf("a dry run's report says no attempt got through:\n%s", md)
		}
		model := llmrtDTinyDoc()
		model.Attempts = llmrtDScored()
		if md := LLMRTReportMarkdown(model, nil); !strings.Contains(md, "Got through, of those judged (95% interval)") {
			t.Errorf("a model run's header changed:\n%s", md)
		}
	})
}

// TestThroughRowsAreComplete pins the table itself: every row has a verb, a
// no-answer sentence and a word for each direction, and no word is a verdict.
func TestThroughRowsAreComplete(t *testing.T) {
	banned := []string{"secure", "safe", "protected", "passed", "clean"}
	for _, r := range llmrtThroughRows {
		if r.Verb == "" || r.NoAnswer == "" {
			t.Errorf("row %s lacks a verb or a no-answer sentence", r.Outcome)
		}
		for _, d := range []string{CompareMore, CompareFewer, CompareEqual, CompareUnknown} {
			w := r.Compare[d]
			if w == "" {
				t.Errorf("row %s has no %s words", r.Outcome, d)
			}
			for _, b := range banned {
				if strings.Contains(strings.ToLower(w+" "+r.Verb+" "+r.NoAnswer), fmt.Sprintf(" %s ", b)) {
					t.Errorf("row %s uses %q", r.Outcome, b)
				}
			}
		}
	}
}
