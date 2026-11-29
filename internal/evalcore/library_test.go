package evalcore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// scriptedJudge answers each call with the next reply (the last repeats) and
// records every prompt. No live model.
type scriptedJudge struct {
	mu      sync.Mutex
	replies []string
	prompts []string
	err     error
}

func (j *scriptedJudge) Judge(_ context.Context, req JudgeRequest) (JudgeResponse, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.prompts = append(j.prompts, req.Prompt)
	if j.err != nil {
		return JudgeResponse{}, j.err
	}
	i := len(j.prompts) - 1
	if i >= len(j.replies) {
		i = len(j.replies) - 1
	}
	return JudgeResponse{Text: j.replies[i]}, nil
}

func mustBuild(t *testing.T, name string, params map[string]string, judge JudgeClient) Scorer {
	t.Helper()
	sc, err := Build(Spec{Name: name, Params: params}, judge)
	if err != nil {
		t.Fatalf("Build %s: %v", name, err)
	}
	return sc
}

func scoreOne(t *testing.T, sc Scorer, s Sample) Score {
	t.Helper()
	got, err := sc.Score(context.Background(), s)
	if err != nil {
		t.Fatalf("%s: %v", sc.Name(), err)
	}
	return got
}

// TestCatalogCoversRegistry: every registered scorer has exactly one catalog
// row, a judge row carries an aggregate, and a fixed rubric carries no
// placeholder outside the closed table (no customer content in a rubric).
func TestCatalogCoversRegistry(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Catalog() {
		if seen[r.Name] {
			t.Fatalf("duplicate catalog row %s", r.Name)
		}
		seen[r.Name] = true
		if _, ok := registry[r.Name]; !ok {
			t.Fatalf("catalog row %s has no registry entry", r.Name)
		}
		if r.Judge && r.Aggregate == "" {
			t.Fatalf("judge row %s has no aggregate", r.Name)
		}
		if r.RangeMin != 0 || r.RangeMax != 1 {
			t.Fatalf("%s range %v-%v", r.Name, r.RangeMin, r.RangeMax)
		}
		rest := r.Rubric
		for _, f := range judgeFields {
			rest = strings.ReplaceAll(rest, f.placeholder, "")
		}
		if strings.Contains(rest, "{{") {
			t.Fatalf("%s rubric has an unknown placeholder", r.Name)
		}
		if r.WindowField != "" && !strings.Contains(r.Rubric, r.WindowField) {
			t.Fatalf("%s windows %s, which its rubric does not use", r.Name, r.WindowField)
		}
	}
	for name := range registry {
		if !seen[name] {
			t.Fatalf("registry entry %s has no catalog row", name)
		}
	}
	if !NeedsJudge("faithfulness") || NeedsJudge("trajectory") || NeedsJudge("nope") {
		t.Fatal("NeedsJudge")
	}
	if !ReadsContent("relevance") || ReadsContent("status_ok") || ReadsContent("tool_call") {
		t.Fatal("ReadsContent")
	}
}

func TestScorerFaithfulness(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score": 0.25, "rationale": "one claim is unsupported"}`}}
	sc := mustBuild(t, "faithfulness", nil, j)
	got := scoreOne(t, sc, Sample{Input: "the sky is blue", Output: "the sky is green"})
	if got.Score != 0.25 || got.Passed || got.Windows != 1 || got.Rationale != "one claim is unsupported" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(j.prompts[0], "SOURCE") || !strings.Contains(j.prompts[0], "the sky is green") {
		t.Fatalf("prompt %q", j.prompts[0])
	}
	if _, err := Build(Spec{Name: "faithfulness", Params: map[string]string{"aggregate": "mean"}}, j); err == nil {
		t.Fatal("faithfulness took an aggregate override")
	}
	if _, err := Build(Spec{Name: "faithfulness"}, nil); err == nil {
		t.Fatal("faithfulness built without a judge")
	}
}

func TestScorerRelevance(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score": 0.9, "rationale": "on topic"}`}}
	sc := mustBuild(t, "relevance", map[string]string{"threshold": "0.8"}, j)
	got := scoreOne(t, sc, Sample{Input: "what is 2+2", Output: "4"})
	if got.Score != 0.9 || !got.Passed || got.Scorer != "relevance" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(j.prompts[0], "REQUEST:\nwhat is 2+2") {
		t.Fatalf("prompt %q", j.prompts[0])
	}
}

func TestScorerAgentJudge(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score": 0.6, "rationale": "an extra search"}`}}
	sc := mustBuild(t, "agent_judge", nil, j)
	got := scoreOne(t, sc, Sample{
		Input: "book a flight", Output: "booked",
		Trajectory: []ToolCall{{Name: "search", Args: `{"q":"flights"}`}, {Name: "book"}},
	})
	if got.Score != 0.6 || !got.Passed {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(j.prompts[0], "1. search {\"q\":\"flights\"}\n2. book\n") {
		t.Fatalf("trajectory not rendered: %q", j.prompts[0])
	}
}

func TestScorerTrajectory(t *testing.T) {
	act := []ToolCall{{Name: "search"}, {Name: "read"}, {Name: "search"}, {Name: "write"}}
	cases := []struct {
		name   string
		params map[string]string
		ref    string
		want   float64
		passed bool
		not    string
	}{
		{"in order, all found", map[string]string{"expected": "search|write"}, "", 1, true, ""},
		{"in order, partial credit", map[string]string{"expected": "search,write,deploy"}, "", 2.0 / 3, false, ""},
		{"in order, wrong order", map[string]string{"expected": "write|read"}, "", 0.5, false, ""},
		{"exact equal", map[string]string{"expected": "search|read|search|write", "match": "exact"}, "", 1, true, ""},
		{"exact with an extra step", map[string]string{"expected": "search|read|write", "match": "exact"}, "", 0.75, false, ""},
		{"any order", map[string]string{"expected": "write|read", "match": "any_order"}, "", 1, true, ""},
		{"any order counts multiplicity", map[string]string{"expected": "write|write", "match": "any_order"}, "", 0.5, false, ""},
		{"reference JSON names", nil, `["read","write"]`, 1, true, ""},
		{"reference JSON objects", nil, `[{"name":"search"},{"name":"deploy"}]`, 0.5, false, ""},
		{"threshold lowers the bar", map[string]string{"expected": "search|deploy", "threshold": "0.5"}, "", 0.5, true, ""},
		{"no expected sequence", nil, "", 0, false, NotScoredNoReference},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scoreOne(t, mustBuild(t, "trajectory", c.params, nil), Sample{Trajectory: act, Reference: c.ref})
			if got.NotScored != c.not || got.Passed != c.passed || fmt.Sprintf("%.4f", got.Score) != fmt.Sprintf("%.4f", c.want) {
				t.Fatalf("%+v, want score %.4f passed %v not %q", got, c.want, c.passed, c.not)
			}
		})
	}
	if _, err := Build(Spec{Name: "trajectory", Params: map[string]string{"match": "fuzzy"}}, nil); err == nil {
		t.Fatal("an unknown match mode built")
	}
}

func TestScorerToolCall(t *testing.T) {
	traj := []ToolCall{
		{Name: "get_weather", Args: `{"city":"Paris","unit":"c"}`},
		{Name: "get_weather", Args: `{"city":"Rome"}`},
		{Name: "send", Args: `not json`},
	}
	cases := []struct {
		name   string
		params map[string]string
		ref    string
		want   float64
		passed bool
		not    string
	}{
		{"name and args match one call", map[string]string{"name": "get_weather", "args": `{"city":"Rome"}`}, "", 1, true, ""},
		{"best of several calls", map[string]string{"name": "get_weather", "args": `{"city":"Paris","unit":"f"}`}, "", 0.5, false, ""},
		{"name only", map[string]string{"name": "send"}, "", 1, true, ""},
		{"no such call", map[string]string{"name": "delete"}, "", 0, false, ""},
		{"strict, exact key set", map[string]string{"name": "get_weather", "args": `{"city":"Rome"}`, "strict": "true"}, "", 1, true, ""},
		{"strict counts extra keys", map[string]string{"name": "get_weather", "args": `{"city":"Paris"}`, "strict": "true"}, "", 0.5, false, ""},
		{"strict with only the extra-key call", map[string]string{"name": "get_weather", "args": `{"unit":"c"}`, "strict": "true"}, "", 0.5, false, ""},
		{"unparseable call arguments", map[string]string{"name": "send", "args": `{"to":"a"}`}, "", 0, false, ""},
		{"reference call", nil, `{"name":"get_weather","arguments":{"city":"Paris","unit":"c"}}`, 1, true, ""},
		{"numbers compare by value", map[string]string{"name": "n", "args": `{"x":1}`}, "", 1, true, ""},
		{"no expected call", nil, "", 0, false, NotScoredNoReference},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := traj
			if c.name == "numbers compare by value" {
				tr = []ToolCall{{Name: "n", Args: `{"x":1.0}`}}
			}
			got := scoreOne(t, mustBuild(t, "tool_call", c.params, nil), Sample{Trajectory: tr, Reference: c.ref})
			if got.NotScored != c.not || got.Passed != c.passed || fmt.Sprintf("%.4f", got.Score) != fmt.Sprintf("%.4f", c.want) {
				t.Fatalf("%+v, want score %.4f passed %v not %q", got, c.want, c.passed, c.not)
			}
		})
	}
	for _, bad := range []map[string]string{{"args": `{"a":1}`}, {"name": "x", "args": "[1]"}, {"name": "x", "strict": "maybe"}, {"name": "x", "threshold": "2"}} {
		if _, err := Build(Spec{Name: "tool_call", Params: bad}, nil); err == nil {
			t.Fatalf("built with %v", bad)
		}
	}
}

// bigText is n bytes of paragraphs, each paragraph naming its index.
func bigText(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "paragraph %d: %s\n\n", i, strings.Repeat("lorem ipsum ", 30))
	}
	return b.String()[:n]
}

// TestWindowedJudgeScoresLargeTraceInFull: an output over the window is
// judged in windows; every byte of it reaches the judge, every prompt stays
// within the window, and the result records the window count.
func TestWindowedJudgeScoresLargeTraceInFull(t *testing.T) {
	out := bigText(100 * 1024)
	j := &scriptedJudge{replies: []string{`{"score": 1, "rationale": "fine"}`}}
	sc := mustBuild(t, "relevance", nil, j)
	got := scoreOne(t, sc, Sample{Input: "summarise the report", Output: out})
	if got.NotScored != "" || got.Windows < 5 || got.Windows != len(j.prompts) || got.Score != 1 {
		t.Fatalf("%+v (prompts %d)", got, len(j.prompts))
	}
	for i, p := range j.prompts {
		if len(p) > DefaultWindowBytes {
			t.Fatalf("window %d is %d bytes, over %d", i, len(p), DefaultWindowBytes)
		}
		if !strings.Contains(p, "summarise the report") {
			t.Fatalf("window %d lost the request", i)
		}
	}
	// Coverage: every paragraph marker of the output is in some window.
	for i := 0; ; i++ {
		marker := fmt.Sprintf("paragraph %d:", i)
		if !strings.Contains(out, marker) {
			break
		}
		found := false
		for _, p := range j.prompts {
			if strings.Contains(p, marker) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%q reached no window", marker)
		}
	}
	if !strings.HasPrefix(got.Rationale, fmt.Sprintf("judged in %d windows, mean", got.Windows)) {
		t.Fatalf("rationale %q", got.Rationale)
	}
	// llm_judge windows the author's prompt the same way.
	j2 := &scriptedJudge{replies: []string{`0.5`}}
	lj := mustBuild(t, "llm_judge", map[string]string{"prompt": "Rate {{output}} for {{input}}"}, j2)
	if g := scoreOne(t, lj, Sample{Input: "q", Output: out}); g.Windows < 5 || g.NotScored != "" {
		t.Fatalf("llm_judge %+v", g)
	}
}

// TestWindowAggregationRule: each judge row folds windows by its declared
// rule; llm_judge takes the rule as a param.
func TestWindowAggregationRule(t *testing.T) {
	out := bigText(60 * 1024)
	replies := []string{`{"score":0.9,"rationale":"a"}`, `{"score":0.2,"rationale":"the low one"}`, `{"score":0.7,"rationale":"c"}`}
	run := func(name string, params map[string]string) (Score, int) {
		j := &scriptedJudge{replies: replies}
		got := scoreOne(t, mustBuild(t, name, params, j), Sample{Input: "x", Output: out})
		return got, len(j.prompts)
	}
	mean := func(n int) float64 {
		sum := 0.9 + 0.2 + 0.7
		for i := 3; i < n; i++ {
			sum += 0.7
		}
		return sum / float64(n)
	}
	got, n := run("faithfulness", nil)
	if got.Score != 0.2 || n < 3 || !strings.Contains(got.Rationale, "min 0.200: the low one") {
		t.Fatalf("faithfulness (min) %+v over %d", got, n)
	}
	got, n = run("relevance", nil)
	if fmt.Sprintf("%.6f", got.Score) != fmt.Sprintf("%.6f", mean(n)) {
		t.Fatalf("relevance (mean) %v, want %v", got.Score, mean(n))
	}
	got, _ = run("llm_judge", map[string]string{"prompt": "{{output}}", "aggregate": "min"})
	if got.Score != 0.2 {
		t.Fatalf("llm_judge aggregate=min %v", got.Score)
	}
	if _, err := Aggregate("median", []float64{1}); err == nil {
		t.Fatal("an unknown aggregate folded")
	}
	if v, _ := Aggregate(AggregateMin, []float64{0.4, 0.1, 0.3}); v != 0.1 {
		t.Fatal(v)
	}
	if v, _ := Aggregate(AggregateMean, []float64{0.5, 1}); v != 0.75 {
		t.Fatal(v)
	}
}

// TestOverCapScorerNotScored: a part that must stay whole and does not fit,
// and content the host read clipped, are not scored, visibly, with no judge
// call and outside the summary.
func TestOverCapScorerNotScored(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score":1}`}}
	sc := mustBuild(t, "faithfulness", nil, j)
	// faithfulness windows the output; its source is the whole input, which
	// does not fit a window.
	got := scoreOne(t, sc, Sample{Input: bigText(40 * 1024), Output: "short"})
	if got.NotScored != NotScoredInputTooLarge || got.Score != 0 || got.Passed || len(j.prompts) != 0 {
		t.Fatalf("%+v (prompts %d)", got, len(j.prompts))
	}
	// A prompt with nothing to window.
	fixed := mustBuild(t, "llm_judge", map[string]string{"prompt": strings.Repeat("x", 30*1024)}, j)
	if g := scoreOne(t, fixed, Sample{Output: "o"}); g.NotScored != NotScoredInputTooLarge {
		t.Fatalf("%+v", g)
	}
	// Clipped content: Run declines every content scorer, scores the rest.
	codes := []Scorer{mustBuild(t, "non_empty", nil, nil), mustBuild(t, "status_ok", nil, nil), sc}
	res := Run(context.Background(), []Sample{{Output: "partial", Clipped: true, Facts: SpanFacts{Status: "ok"}}}, codes)
	if res[0].Score.NotScored != NotScoredInputTooLarge || res[1].Score.NotScored != "" || !res[1].Score.Passed || res[2].Score.NotScored != NotScoredInputTooLarge {
		t.Fatalf("%+v", res)
	}
	sum := Summarize(res)
	if sum.Total != 1 || sum.Passed != 1 || sum.NotScored != 2 || sum.MeanScore != 1 {
		t.Fatalf("summary %+v", sum)
	}
	if len(j.prompts) != 0 {
		t.Fatal("a clipped sample reached the judge")
	}
}

// TestWindowCountBound: an input that needs more windows than the limit is
// not scored, and no window is judged (never a partial score as a whole one).
func TestWindowCountBound(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score":1}`}}
	sc := mustBuild(t, "relevance", map[string]string{"max_windows": "2"}, j)
	got := scoreOne(t, sc, Sample{Input: "q", Output: bigText(80 * 1024)})
	if got.NotScored != NotScoredWindowLimit || len(j.prompts) != 0 || !strings.Contains(got.Rationale, "limit is 2") {
		t.Fatalf("%+v (prompts %d)", got, len(j.prompts))
	}
	// Within the default limit the same input scores.
	if g := scoreOne(t, mustBuild(t, "relevance", nil, j), Sample{Input: "q", Output: bigText(80 * 1024)}); g.NotScored != "" {
		t.Fatalf("%+v", g)
	}
	for _, bad := range []map[string]string{{"max_windows": "0"}, {"max_windows": "33"}, {"window_bytes": "100"}, {"window_bytes": "40000"}} {
		if _, err := Build(Spec{Name: "relevance", Params: bad}, j); err == nil {
			t.Fatalf("built with %v", bad)
		}
	}
}

// TestJudgeErrorFailsClosed: a failed judge call is an error Run records as a
// failed result (the pre-existing contract), not a not-scored one.
func TestJudgeErrorFailsClosed(t *testing.T) {
	j := &scriptedJudge{err: errors.New("prompt too large")}
	res := Run(context.Background(), []Sample{{Input: "a", Output: "b"}}, []Scorer{mustBuild(t, "relevance", nil, j)})
	if res[0].Score.Passed || res[0].Score.NotScored != "" || !strings.Contains(res[0].Score.Rationale, "prompt too large") {
		t.Fatalf("%+v", res[0])
	}
}

// TestSplitWindows: cuts land on message boundaries, windows overlap, stay
// within size, keep runes whole, and cover the text.
func TestSplitWindows(t *testing.T) {
	cases := []struct {
		name string
		text string
		size int
	}{
		{"fits", "short text", 100},
		{"paragraphs", bigText(10 * 1024), 3000},
		{"one long word", strings.Repeat("a", 5000), 1000},
		{"multibyte", strings.Repeat("héllo wörld ✓ ", 600), 1000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spans := splitSpans(c.text, c.size, c.size/8)
			if len(c.text) <= c.size && len(spans) != 1 {
				t.Fatalf("%d windows for a fitting text", len(spans))
			}
			pos := 0
			for i, sp := range spans {
				w := c.text[sp[0]:sp[1]]
				if len(w) > c.size || len(w) == 0 || !utf8.ValidString(w) {
					t.Fatalf("window %d has %d bytes (valid %v)", i, len(w), utf8.ValidString(w))
				}
				if sp[0] > pos {
					t.Fatalf("gap before window %d: covered to %d, window starts at %d", i, pos, sp[0])
				}
				if i > 0 && sp[0] <= spans[i-1][0] {
					t.Fatalf("window %d does not move forward", i)
				}
				pos = sp[1]
			}
			if pos != len(c.text) {
				t.Fatalf("covered %d of %d bytes", pos, len(c.text))
			}
		})
	}
	ws := SplitWindows(bigText(10*1024), 3000, 375)
	for i, w := range ws[:len(ws)-1] {
		if !strings.HasSuffix(w, "\n\n") {
			t.Fatalf("window %d did not end on a paragraph break", i)
		}
	}
}
