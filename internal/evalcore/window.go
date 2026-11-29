package evalcore

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Windowed judge scoring (lead addendum L-201, lane W2-EVALS scope 5).
//
// The shared remote judge client refuses a prompt over 32 KiB
// (judgeclient.ErrJudgePromptTooLarge) and the eval content read is no longer
// clipped, so a judge scorer meets inputs bigger than one judge call can
// take. A judge scorer never cuts such an input: it splits one field of the
// prompt (the scorer row's window field) into overlapping windows cut on
// message boundaries where it can, judges every window, and aggregates the
// window scores by the scorer row's rule (min for a safety-type check, mean
// for a quality score). The result records how many windows it took. An input
// the scorer cannot judge whole is scored NotScored, visibly: the fields that
// must stay whole do not fit, or it would take more windows than the limit.

const (
	// DefaultWindowBytes is the default size of one judge prompt, the
	// rendered rubric included: under the 32 KiB client cap with room for the
	// client's own framing.
	DefaultWindowBytes = 24 * 1024
	// MinWindowBytes is the smallest window a scorer may be configured with,
	// and the least room the windowed field must have in a prompt: a window
	// smaller than this is noise, not a judgement.
	MinWindowBytes = 2 * 1024
	// MaxWindowBytes is the largest window a scorer may be configured with:
	// the client cap.
	MaxWindowBytes = 32 * 1024
	// DefaultMaxWindows bounds the judge calls one sample may take.
	DefaultMaxWindows = 8
	// MaxMaxWindows is the highest window limit a scorer may be configured
	// with.
	MaxMaxWindows = 32
	// windowOverlapDivisor sets the overlap between consecutive windows to
	// one eighth of the window, so a sentence cut at a window edge is whole
	// in one of the two windows.
	windowOverlapDivisor = 8
)

// Aggregation rules (a scorer row's Aggregate, llm_judge's aggregate param).
const (
	AggregateMin  = "min"
	AggregateMean = "mean"
)

// aggregators is the closed aggregation table: each rule folds the window
// scores into one.
var aggregators = map[string]func(scores []float64) float64{
	AggregateMin: func(xs []float64) float64 {
		m := xs[0]
		for _, x := range xs[1:] {
			if x < m {
				m = x
			}
		}
		return m
	},
	AggregateMean: func(xs []float64) float64 {
		var sum float64
		for _, x := range xs {
			sum += x
		}
		return sum / float64(len(xs))
	},
}

// Aggregate folds window scores by rule. An unknown rule or no scores is an
// error (a row names its rule; a sample with no window has nothing to fold).
func Aggregate(rule string, scores []float64) (float64, error) {
	f, ok := aggregators[rule]
	if !ok {
		return 0, fmt.Errorf("evalcore: unknown aggregate %q", rule)
	}
	if len(scores) == 0 {
		return 0, fmt.Errorf("evalcore: nothing to aggregate")
	}
	return f(scores), nil
}

// WindowConfig is a judge scorer's windowing: the prompt size, the window
// limit and the aggregation rule.
type WindowConfig struct {
	WindowBytes int
	MaxWindows  int
	Aggregate   string
}

// windowConfigFrom reads the window params (window_bytes, max_windows,
// aggregate) over a row's defaults. allowAggregate is false for a scorer
// whose rule is fixed by its rubric.
func windowConfigFrom(params map[string]string, def WindowConfig, allowAggregate bool) (WindowConfig, error) {
	c := def
	if v, ok := params["window_bytes"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < MinWindowBytes || n > MaxWindowBytes {
			return c, fmt.Errorf("eval: window_bytes must be %d-%d", MinWindowBytes, MaxWindowBytes)
		}
		c.WindowBytes = n
	}
	if v, ok := params["max_windows"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxMaxWindows {
			return c, fmt.Errorf("eval: max_windows must be 1-%d", MaxMaxWindows)
		}
		c.MaxWindows = n
	}
	if v, ok := params["aggregate"]; ok {
		if !allowAggregate {
			return c, fmt.Errorf("eval: this scorer's aggregate is fixed (%s)", def.Aggregate)
		}
		if _, known := aggregators[v]; !known {
			return c, fmt.Errorf("eval: aggregate must be %s or %s", AggregateMin, AggregateMean)
		}
		c.Aggregate = v
	}
	return c, nil
}

// SplitWindows splits text into windows of at most size bytes. Consecutive
// windows overlap by about overlap bytes, and each cut falls on the last
// message boundary in the window's back quarter where there is one (a blank
// line, then a line break, then a space), else on a rune boundary. Every byte
// of text is in at least one window; text that fits is one window. Pure.
func SplitWindows(text string, size, overlap int) []string {
	spans := splitSpans(text, size, overlap)
	out := make([]string, len(spans))
	for i, sp := range spans {
		out[i] = text[sp[0]:sp[1]]
	}
	return out
}

// splitSpans is SplitWindows as [start, end) byte offsets.
func splitSpans(text string, size, overlap int) [][2]int {
	if size <= 0 {
		return nil
	}
	if len(text) <= size {
		return [][2]int{{0, len(text)}}
	}
	if overlap < 0 || overlap >= size/2 {
		overlap = size / windowOverlapDivisor
	}
	var out [][2]int
	start := 0
	for {
		if len(text)-start <= size {
			return append(out, [2]int{start, len(text)})
		}
		end := cutPoint(text, start, start+size)
		out = append(out, [2]int{start, end})
		next := runeStart(text, end-overlap)
		if next <= start {
			// The overlap would not move forward (a window too small for it):
			// continue right after this window instead.
			next = end
		}
		start = next
	}
}

// boundaries is the cut preference table SplitWindows walks: a message break
// first, then a line, then a word.
var boundaries = []string{"\n\n", "\n", " "}

// cutPoint returns where a window from start to at most limit should end: just
// after the last boundary in the window's back quarter, else the rune boundary
// at or before limit.
func cutPoint(text string, start, limit int) int {
	floor := start + (limit-start)*3/4
	for _, b := range boundaries {
		if i := strings.LastIndex(text[floor:limit], b); i >= 0 {
			return floor + i + len(b)
		}
	}
	return runeStart(text, limit)
}

// runeStart moves i back to the start of the rune it falls in (0 when i is
// negative).
func runeStart(text string, i int) int {
	if i <= 0 {
		return 0
	}
	if i >= len(text) {
		return len(text)
	}
	for i > 0 && !utf8.RuneStart(text[i]) {
		i--
	}
	return i
}

// judgeField names one placeholder of a judge prompt and how to read it from
// a sample.
type judgeField struct {
	placeholder string
	read        func(s Sample) string
}

// judgeFields is the placeholder table every judge prompt renders.
var judgeFields = []judgeField{
	{"{{input}}", func(s Sample) string { return s.Input }},
	{"{{output}}", func(s Sample) string { return s.Output }},
	{"{{reference}}", func(s Sample) string { return s.Reference }},
	{"{{trajectory}}", func(s Sample) string { return renderTrajectory(s.Trajectory) }},
}

// renderTrajectory writes a trajectory one call per line, for a judge. A call
// whose arguments the host could not read says so, so the judge never takes
// it for a call that had none.
func renderTrajectory(calls []ToolCall) string {
	var b strings.Builder
	for i, c := range calls {
		fmt.Fprintf(&b, "%d. %s", i+1, c.Name)
		switch {
		case c.ArgsNotRead != "":
			b.WriteString(" (arguments not available)")
		case c.Args != "":
			b.WriteString(" ")
			b.WriteString(c.Args)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderPrompt substitutes values into template.
func renderPrompt(template string, values map[string]string) string {
	pairs := make([]string, 0, 2*len(judgeFields))
	for _, f := range judgeFields {
		pairs = append(pairs, f.placeholder, values[f.placeholder])
	}
	return strings.NewReplacer(pairs...).Replace(template)
}

// windowPlan is the judge prompts for one sample, or why there are none.
type windowPlan struct {
	prompts   []string
	notScored string
	detail    string
}

// planWindows renders template over s within c. windowField is the
// placeholder that may be windowed ("" = the largest field the template
// uses). Pure.
func planWindows(template string, s Sample, c WindowConfig, windowField string) windowPlan {
	values := map[string]string{}
	for _, f := range judgeFields {
		values[f.placeholder] = f.read(s)
	}
	full := renderPrompt(template, values)
	if len(full) <= c.WindowBytes {
		return windowPlan{prompts: []string{full}}
	}
	field := windowField
	if field == "" {
		field = largestField(template, values)
	}
	uses := strings.Count(template, field)
	if uses == 0 {
		return windowPlan{
			notScored: NotScoredInputTooLarge,
			detail:    fmt.Sprintf("the prompt is %d bytes, over the %d byte window, and has no part that can be windowed", len(full), c.WindowBytes),
		}
	}
	rest := map[string]string{}
	for k, v := range values {
		rest[k] = v
	}
	rest[field] = ""
	fixed := len(renderPrompt(template, rest))
	room := (c.WindowBytes - fixed) / uses
	if room < MinWindowBytes {
		return windowPlan{
			notScored: NotScoredInputTooLarge,
			detail:    fmt.Sprintf("the parts that must stay whole take %d of the %d byte window", fixed, c.WindowBytes),
		}
	}
	parts := SplitWindows(values[field], room, room/windowOverlapDivisor)
	if len(parts) > c.MaxWindows {
		return windowPlan{
			notScored: NotScoredWindowLimit,
			detail:    fmt.Sprintf("it needs %d windows and the limit is %d", len(parts), c.MaxWindows),
		}
	}
	prompts := make([]string, len(parts))
	for i, p := range parts {
		rest[field] = p
		prompts[i] = renderPrompt(template, rest)
	}
	return windowPlan{prompts: prompts}
}

// largestField is the template's longest used field.
func largestField(template string, values map[string]string) string {
	best, size := "", -1
	for _, f := range judgeFields {
		if !strings.Contains(template, f.placeholder) {
			continue
		}
		if n := len(values[f.placeholder]); n > size {
			best, size = f.placeholder, n
		}
	}
	return best
}

// windowedJudge is the one judge path every judge scorer takes: plan the
// windows, judge each, aggregate. passAt is the scorer's pass threshold.
type windowedJudge struct {
	name        string
	model       string
	template    string
	windowField string
	cfg         WindowConfig
	passAt      float64
	judge       JudgeClient
}

func (w windowedJudge) Name() string { return w.name }

func (w windowedJudge) Score(ctx context.Context, s Sample) (Score, error) {
	plan := planWindows(w.template, s, w.cfg, w.windowField)
	if plan.notScored != "" {
		return Score{Scorer: w.name, NotScored: plan.notScored, Rationale: "not scored: " + plan.detail}, nil
	}
	scores := make([]float64, len(plan.prompts))
	rationales := make([]string, len(plan.prompts))
	for i, p := range plan.prompts {
		resp, err := w.judge.Judge(ctx, JudgeRequest{Model: w.model, Prompt: p})
		if err != nil {
			return Score{}, fmt.Errorf("eval: %s judge call failed (window %d of %d): %w", w.name, i+1, len(plan.prompts), err)
		}
		scores[i], rationales[i] = parseJudgeReply(resp.Text)
	}
	score, err := Aggregate(w.cfg.Aggregate, scores)
	if err != nil {
		return Score{}, err
	}
	rationale := rationales[0]
	if len(scores) > 1 {
		pick := pickRationale(w.cfg.Aggregate, scores)
		rationale = fmt.Sprintf("judged in %d windows, %s %.3f: %s", len(scores), w.cfg.Aggregate, score, rationales[pick])
	}
	return Score{Scorer: w.name, Score: score, Passed: score >= w.passAt, Rationale: rationale, Windows: len(scores)}, nil
}

// pickRationale is the window whose rationale explains the aggregate: the
// lowest window for min, the first for mean.
func pickRationale(rule string, scores []float64) int {
	if rule != AggregateMin {
		return 0
	}
	at := 0
	for i, x := range scores {
		if x < scores[at] {
			at = i
		}
	}
	return at
}
