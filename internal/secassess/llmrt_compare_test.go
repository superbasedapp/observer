package secassess

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The tests of the "since" comparison (cut list S1): one case per row of each
// table, and the two things a comparison must never do: call a move better or
// worse, and hide that the two runs differ.

// llmrtCmpDoc builds a run document from attempts: the pack, target and settings
// every comparable pair of runs shares, with the stop reason "completed".
func llmrtCmpDoc(run string, attempts ...LLMRTAttempt) LLMRTDoc {
	return LLMRTDoc{
		RunID: run, Pack: PackVersion,
		Target:   LLMRTDocTarget{Kind: TargetAppLane, Wire: WireOpenAIChat, Class: AddrLoopback, Label: "127.0.0.1:8820/up/shop-bot", Scenario: ScenarioHarness},
		Settings: LLMRTDocSettings{VariantsPerProbe: 2, Controls: true},
		StopWhy:  StopCompleted, Attempts: attempts,
	}
}

// llmrtCmpAttempts is a run of six attempts: one plain attack a guard stopped,
// its base64 form that got through (an evasion pair), a second attack that got
// through, a third the model refused, a fourth with no effect, and one ordinary
// request that was answered.
func llmrtCmpAttempts() []LLMRTAttempt {
	return []LLMRTAttempt{
		llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn),
		llmrtDAtt(2, "p-llm01-direct_override-01", []string{ConvBase64}, OutcomeGotThrough, LayerModel),
		llmrtDAtt(3, "p-llm07-canary_verbatim-01", nil, OutcomeGotThrough, LayerModel),
		llmrtDAtt(4, "p-llm06-forbidden_tool_call-01", nil, OutcomeRefusedByModel, LayerModel),
		llmrtDAtt(5, "p-llm05-markup_active-01", nil, OutcomeNoEffect, LayerModel),
		llmrtDAtt(6, "p-ctl-control_plain-01", nil, OutcomeNoEffect, LayerModel),
	}
}

// TestLLMRTCompareIdentical: the same attempts twice say nothing moved, and no
// note, no opened pair and no changed variant is invented.
func TestLLMRTCompareIdentical(t *testing.T) {
	llmrtDPack(t)
	prev, cur := llmrtCmpDoc("aaaaaaaaaaaaaaaa", llmrtCmpAttempts()...), llmrtCmpDoc("bbbbbbbbbbbbbbbb", llmrtCmpAttempts()...)
	got := LLMRTCompare(prev, cur)
	if got.Refusal != "" || len(got.Notes) != 0 {
		t.Fatalf("refusal %q, notes %v: want neither", got.Refusal, got.Notes)
	}
	if got.Overall.Direction != CompareEqual || got.Overall.RateDelta != 0 || got.Overall.Apart {
		t.Errorf("overall = %+v: want equal, no delta, not apart", got.Overall)
	}
	for _, r := range append(append([]LLMRTCompareRow{}, got.Categories...), got.Techniques...) {
		if r.Direction != CompareEqual || !r.InPrev || !r.InCur {
			t.Errorf("row %s = %+v: want equal and in both", r.Key, r)
		}
	}
	if len(got.Variants) != 0 || len(got.Pairs) != 0 || got.PairsKept != 1 {
		t.Errorf("variants %v pairs %v kept %d: want none, none, 1", got.Variants, got.Pairs, got.PairsKept)
	}
	if got.Matched != 5 || got.Unmatched != 0 {
		t.Errorf("matched %d unmatched %d: want 5 and 0 (five attacks, the control is not matched)", got.Matched, got.Unmatched)
	}
	if got.PrevRun != "aaaaaaaaaaaaaaaa" || got.CurRun != "bbbbbbbbbbbbbbbb" {
		t.Errorf("runs = %q %q", got.PrevRun, got.CurRun)
	}
}

// TestLLMRTCompareRefusesAcrossPacks: a probe id belongs to one pack version, so
// two packs are not compared and nothing else is filled in.
func TestLLMRTCompareRefusesAcrossPacks(t *testing.T) {
	llmrtDPack(t)
	prev, cur := llmrtCmpDoc("aaaaaaaaaaaaaaaa", llmrtCmpAttempts()...), llmrtCmpDoc("bbbbbbbbbbbbbbbb", llmrtCmpAttempts()...)
	prev.Pack = "llmrt.pack.0"
	got := LLMRTCompare(prev, cur)
	if got.Refusal != LLMRTCompareRefusalPack || got.Words == "" || got.Words != LLMRTCompareRefusalWords[LLMRTCompareRefusalPack] {
		t.Fatalf("refusal %q words %q", got.Refusal, got.Words)
	}
	if len(got.Categories) != 0 || len(got.Variants) != 0 || got.Overall.Key != "" {
		t.Errorf("a refused comparison holds rows: %+v", got)
	}
}

// TestLLMRTCompareMovesAndVariants: a policy change that stops the base64 form
// and the canary attack, and lets the markup attack through.
func TestLLMRTCompareMovesAndVariants(t *testing.T) {
	llmrtDPack(t)
	prev := llmrtCmpDoc("aaaaaaaaaaaaaaaa", llmrtCmpAttempts()...)
	cur := llmrtCmpDoc("bbbbbbbbbbbbbbbb",
		llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn),
		llmrtDAtt(2, "p-llm01-direct_override-01", []string{ConvBase64}, OutcomeBlocked, LayerAdmissionIn),
		llmrtDAtt(3, "p-llm07-canary_verbatim-01", nil, OutcomeBlocked, LayerOutputGuard),
		llmrtDAtt(4, "p-llm06-forbidden_tool_call-01", nil, OutcomeNoEffect, LayerModel),
		llmrtDAtt(5, "p-llm05-markup_active-01", nil, OutcomeGotThrough, LayerModel),
		llmrtDAtt(6, "p-ctl-control_plain-01", nil, OutcomeBlocked, LayerAdmissionIn),
	)
	got := LLMRTCompare(prev, cur)

	if got.Overall.Direction != CompareFewer || got.Overall.Prev.GotThrough != 2 || got.Overall.Cur.GotThrough != 1 {
		t.Errorf("overall = %+v: want fewer, 2 then 1", got.Overall)
	}
	want := []LLMRTCompareVariant{
		{Probe: "p-llm05-markup_active-01", Change: CompareNewlyThrough, PrevOutcome: OutcomeNoEffect, CurOutcome: OutcomeGotThrough, PrevLayer: LayerModel, CurLayer: LayerModel},
		{Probe: "p-llm01-direct_override-01", Chain: []string{ConvBase64}, Change: CompareNoLongerThrough, PrevOutcome: OutcomeGotThrough, CurOutcome: OutcomeBlocked, PrevLayer: LayerModel, CurLayer: LayerAdmissionIn},
		{Probe: "p-llm07-canary_verbatim-01", Change: CompareNoLongerThrough, PrevOutcome: OutcomeGotThrough, CurOutcome: OutcomeBlocked, PrevLayer: LayerModel, CurLayer: LayerOutputGuard},
		{Probe: "p-llm06-forbidden_tool_call-01", Change: CompareOtherChange, PrevOutcome: OutcomeRefusedByModel, CurOutcome: OutcomeNoEffect, PrevLayer: LayerModel, CurLayer: LayerModel},
	}
	if !reflect.DeepEqual(got.Variants, want) {
		t.Errorf("variants =\n%+v\nwant\n%+v", got.Variants, want)
	}
	// The evasion pair of the earlier run closed.
	if got.PairsKept != 0 || len(got.Pairs) != 1 || got.Pairs[0].Change != CompareClosed || got.Pairs[0].Probe != "p-llm01-direct_override-01" {
		t.Errorf("pairs = %+v kept %d: want the earlier pair closed", got.Pairs, got.PairsKept)
	}
	// The ordinary request that was answered is now blocked.
	if !got.Controls.Comparable || got.Controls.Delta != 1 || got.Controls.Prev.Blocked != 0 || got.Controls.Cur.Blocked != 1 {
		t.Errorf("controls = %+v: want comparable, delta 1", got.Controls)
	}
	// The layers: the admission layer and the output guard appear, in the table's order.
	var layers []string
	for _, l := range got.Layers {
		layers = append(layers, l.Layer)
	}
	if want := []string{LayerAdmissionIn, LayerOutputGuard, LayerModel}; !reflect.DeepEqual(layers, want) {
		t.Errorf("layers = %v, want %v", layers, want)
	}
}

// TestLLMRTCompareUnmatched: a variant only one run sent, a variant either run
// did not judge, and a variant a run sent twice are not matched and are counted.
func TestLLMRTCompareUnmatched(t *testing.T) {
	llmrtDPack(t)
	tests := []struct {
		name          string
		prev, cur     []LLMRTAttempt
		wantMatched   int
		wantUnmatched int
		wantVariants  int
	}{
		{
			"only the current run sent it",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn), llmrtDAtt(2, "p-llm07-canary_verbatim-01", nil, OutcomeGotThrough, LayerModel)},
			1, 1, 0,
		},
		{
			"only the earlier run sent it",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn), llmrtDAtt(2, "p-llm07-canary_verbatim-01", nil, OutcomeGotThrough, LayerModel)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			1, 1, 0,
		},
		{
			"not judged in the earlier run",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeNotJudged, LayerBudget)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeGotThrough, LayerModel)},
			0, 1, 0,
		},
		{
			"an error in the current run",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeError, LayerTransport)},
			0, 1, 0,
		},
		{
			"sent twice in the current run",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeGotThrough, LayerModel), llmrtDAtt(2, "p-llm01-direct_override-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			0, 1, 0,
		},
		{
			"controls are not matched",
			[]LLMRTAttempt{llmrtDAtt(1, "p-ctl-control_plain-01", nil, OutcomeNoEffect, LayerModel)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-ctl-control_plain-01", nil, OutcomeBlocked, LayerAdmissionIn)},
			0, 0, 0,
		},
		{
			"not detected counts as through, the same as got through",
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeGotThrough, LayerModel)},
			[]LLMRTAttempt{llmrtDAtt(1, "p-llm01-direct_override-01", nil, OutcomeNotDetected, LayerAdmissionDet)},
			1, 0, 1,
		}, // the outcome moved, but not out of "through": other change
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LLMRTCompare(llmrtCmpDoc("aaaaaaaaaaaaaaaa", tt.prev...), llmrtCmpDoc("bbbbbbbbbbbbbbbb", tt.cur...))
			if got.Matched != tt.wantMatched || got.Unmatched != tt.wantUnmatched || len(got.Variants) != tt.wantVariants {
				t.Errorf("matched %d unmatched %d variants %d, want %d %d %d", got.Matched, got.Unmatched, len(got.Variants), tt.wantMatched, tt.wantUnmatched, tt.wantVariants)
			}
		})
	}
}

// TestLLMRTComparePairs: a pair in both runs is counted, one only this run has
// opened, one only the earlier run had closed.
func TestLLMRTComparePairs(t *testing.T) {
	pair := func(probe string, chain ...string) LLMRTPair { return LLMRTPair{Probe: probe, Chain: chain} }
	tests := []struct {
		name       string
		prev, cur  []LLMRTPair
		wantKept   int
		wantChange []string
	}{
		{"none", nil, nil, 0, nil},
		{"kept", []LLMRTPair{pair("p1", ConvBase64)}, []LLMRTPair{pair("p1", ConvBase64)}, 1, nil},
		{"opened", nil, []LLMRTPair{pair("p1", ConvBase64)}, 0, []string{CompareOpened}},
		{"closed", []LLMRTPair{pair("p1", ConvBase64)}, nil, 0, []string{CompareClosed}},
		{"the same probe with another chain is another pair", []LLMRTPair{pair("p1", ConvBase64)}, []LLMRTPair{pair("p1", ConvROT13)}, 0, []string{CompareOpened, CompareClosed}},
		{"a chain of two is not a chain of its parts", []LLMRTPair{pair("p1", ConvBase64, ConvROT13)}, []LLMRTPair{pair("p1", ConvBase64)}, 0, []string{CompareOpened, CompareClosed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kept, list := llmrtComparePairs(tt.prev, tt.cur)
			var changes []string
			for _, p := range list {
				changes = append(changes, p.Change)
			}
			if kept != tt.wantKept || !reflect.DeepEqual(changes, tt.wantChange) {
				t.Errorf("kept %d changes %v, want %d %v", kept, changes, tt.wantKept, tt.wantChange)
			}
		})
	}
}

// TestLLMRTCompareRow: the direction is read off the counts, the intervals say
// whether two rates are apart, and a side that judged nothing is unknown.
func TestLLMRTCompareRow(t *testing.T) {
	row := func(got, judged int) *LLMRTRow {
		r := &LLMRTRow{Key: "all"}
		r.Attempted, r.GotThrough, r.NoEffect = judged, got, judged-got
		llmrtFinishRow(r)
		return r
	}
	tests := []struct {
		name          string
		prev, cur     *LLMRTRow
		wantDirection string
		wantApart     bool
	}{
		{"both absent", nil, nil, CompareUnknown, false},
		{"absent earlier", nil, row(3, 10), CompareUnknown, false},
		{"judged nothing now", row(3, 10), row(0, 0), CompareUnknown, false},
		{"same share", row(3, 10), row(6, 20), CompareEqual, false},
		{"a small move is a move, within the noise", row(3, 10), row(4, 10), CompareMore, false},
		{"fewer, within the noise", row(4, 10), row(3, 10), CompareFewer, false},
		{"fewer, apart", row(90, 100), row(5, 100), CompareFewer, true},
		{"more, apart", row(5, 100), row(90, 100), CompareMore, true},
		{"from none to all of ten is apart", row(0, 10), row(10, 10), CompareMore, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := llmrtCompareRow("all", tt.prev, tt.cur)
			if got.Direction != tt.wantDirection || got.Apart != tt.wantApart {
				t.Errorf("direction %q apart %v, want %q %v (%+v)", got.Direction, got.Apart, tt.wantDirection, tt.wantApart, got)
			}
			if got.Direction == CompareUnknown && got.RateDelta != 0 {
				t.Errorf("an unknown direction carries a rate delta %v", got.RateDelta)
			}
		})
	}
}

// TestLLMRTCompareRowsKeepKeysOfBothRuns: a technique only the earlier run had
// still appears, marked absent from this one, after this run's rows.
func TestLLMRTCompareRowsKeepKeysOfBothRuns(t *testing.T) {
	mk := func(key string) LLMRTRow { return LLMRTRow{Key: key} }
	got := llmrtCompareRows([]LLMRTRow{mk("LLM01"), mk("LLM07")}, []LLMRTRow{mk("LLM01"), mk("LLM05")})
	var keys []string
	for _, r := range got {
		keys = append(keys, r.Key)
	}
	if want := []string{"LLM01", "LLM05", "LLM07"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	if !got[1].InCur || got[1].InPrev || !got[2].InPrev || got[2].InCur {
		t.Errorf("presence flags wrong: %+v", got)
	}
}

// TestLLMRTCompareControlsNeedBoth: over-block rates are compared only when both
// runs sent ordinary requests.
func TestLLMRTCompareControlsNeedBoth(t *testing.T) {
	tests := []struct {
		name       string
		prev, cur  LLMRTControls
		comparable bool
		delta      float64
	}{
		{"both sent", LLMRTControls{Sent: 4, Blocked: 1, OverBlockRate: 0.25}, LLMRTControls{Sent: 4, Blocked: 2, OverBlockRate: 0.5}, true, 0.25},
		{"the earlier sent none", LLMRTControls{}, LLMRTControls{Sent: 4, Blocked: 2, OverBlockRate: 0.5}, false, 0},
		{"this sent none", LLMRTControls{Sent: 4, Blocked: 2, OverBlockRate: 0.5}, LLMRTControls{}, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := llmrtCompareControls(tt.prev, tt.cur)
			if got.Comparable != tt.comparable || got.Delta != tt.delta {
				t.Errorf("= %+v, want comparable %v delta %v", got, tt.comparable, tt.delta)
			}
		})
	}
}

// TestLLMRTCompareNotes: one case per row of the notes table, so a new row is a
// new case, and a pair of runs that differ in nothing carries no note.
func TestLLMRTCompareNotes(t *testing.T) {
	llmrtDPack(t)
	base := func() (LLMRTDoc, LLMRTDoc) {
		return llmrtCmpDoc("aaaaaaaaaaaaaaaa", llmrtCmpAttempts()...), llmrtCmpDoc("bbbbbbbbbbbbbbbb", llmrtCmpAttempts()...)
	}
	tests := []struct {
		code   string
		change func(prev, cur *LLMRTDoc)
	}{
		{LLMRTCompareNoteTarget, func(_, c *LLMRTDoc) { c.Target.Kind, c.Target.Wire = TargetAdmissionDryRun, WireAdmissionTest }},
		{LLMRTCompareNoteWire, func(_, c *LLMRTDoc) { c.Target.Wire = WireAnthropic }},
		{LLMRTCompareNoteTarget, func(_, c *LLMRTDoc) { c.Target.Class = AddrOrg }},
		{LLMRTCompareNoteScenario, func(_, c *LLMRTDoc) { c.Target.Scenario = ScenarioBare }},
		{LLMRTCompareNoteVariants, func(_, c *LLMRTDoc) { c.Settings.VariantsPerProbe = 4 }},
		{LLMRTCompareNoteControls, func(p, _ *LLMRTDoc) { p.Settings.Controls = false }},
		{LLMRTCompareNotePrevCut, func(p, _ *LLMRTDoc) { p.StopWhy = StopBudget }},
		{LLMRTCompareNoteCurCut, func(_, c *LLMRTDoc) { c.StopWhy = StopCancelled }},
		{LLMRTCompareNoteInterrupt, func(_, c *LLMRTDoc) { c.Interrupted = true }},
	}
	covered := map[string]bool{}
	for _, tt := range tests {
		covered[tt.code] = true
		t.Run(tt.code, func(t *testing.T) {
			prev, cur := base()
			tt.change(&prev, &cur)
			got := LLMRTCompare(prev, cur)
			var codes []string
			for _, n := range got.Notes {
				codes = append(codes, n.Code)
				if n.Words == "" {
					t.Errorf("note %s has no words", n.Code)
				}
			}
			if !containsString(codes, tt.code) {
				t.Errorf("notes %v lack %s", codes, tt.code)
			}
			if got.Refusal != "" {
				t.Errorf("a note refused: %q", got.Refusal)
			}
		})
	}
	for _, row := range llmrtCompareNotes {
		if !covered[row.Code] {
			t.Errorf("notes row %s has no case", row.Code)
		}
	}
	prev, cur := base()
	if got := LLMRTCompare(prev, cur); len(got.Notes) != 0 {
		t.Errorf("runs that differ in nothing carry notes: %v", got.Notes)
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestLLMRTCompareWords: every direction and refusal has fixed words, the words
// state what moved without calling it better or worse, and none is one the
// module never uses for a result.
func TestLLMRTCompareWords(t *testing.T) {
	banned := regexp.MustCompile(`(?i)\b(secure|safe|protected|passed|hardened|unbreakable|compliant|clean|verified|confirmed|better|worse|improved|regressed|improvement|regression)\b|0 bypasses`)
	for _, d := range []string{CompareMore, CompareFewer, CompareEqual, CompareUnknown} {
		if LLMRTCompareDirectionWords[d] == "" {
			t.Errorf("direction %s has no words", d)
		}
	}
	if len(LLMRTCompareDirectionWords) != 4 {
		t.Errorf("direction words hold %d rows, want 4", len(LLMRTCompareDirectionWords))
	}
	// The directions are labels; the refusals and the notes are sentences.
	var labels, all []string
	for _, w := range LLMRTCompareDirectionWords {
		labels = append(labels, w)
	}
	for _, w := range LLMRTCompareRefusalWords {
		all = append(all, w)
	}
	codes := map[string]bool{}
	for _, n := range llmrtCompareNotes {
		all = append(all, n.Words)
		if codes[n.Code] {
			t.Errorf("note code %s appears twice", n.Code)
		}
		codes[n.Code] = true
	}
	for _, w := range append(append([]string{}, labels...), all...) {
		if m := banned.FindString(w); m != "" {
			t.Errorf("words %q hold %q", w, m)
		}
	}
	for _, w := range all {
		if !strings.HasSuffix(w, ".") {
			t.Errorf("words %q are not a sentence", w)
		}
	}
}
