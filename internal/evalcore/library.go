package evalcore

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// The packaged scorer library (gap row H3, lane W2-EVALS scope 3):
// faithfulness and relevance (judge-based, fixed rubric), agent_judge (a judge
// that reads the trajectory), trajectory (expected tool sequence against the
// actual one, partial credit) and tool_call (one expected call's name and
// arguments, deterministic).
//
// Every scorer, the older ones included, is a row of the catalog below: the
// inputs it reads, whether it calls a judge, its rubric (a fixed text with no
// customer content; the sample is substituted into its placeholders at score
// time), its output range, and for a judge scorer the field it windows and
// how it aggregates windows. Hosts read the catalog (NeedsJudge,
// ReadsContent, Catalog) instead of naming scorers.

// Inputs a scorer can read (ScorerInfo.Inputs).
const (
	InputInput      = "input"
	InputOutput     = "output"
	InputReference  = "reference"
	InputTrajectory = "trajectory"
	InputFacts      = "facts"
)

// ScorerInfo is one catalog row.
type ScorerInfo struct {
	Name string `json:"name"`
	// Inputs are the sample parts the scorer reads.
	Inputs []string `json:"inputs"`
	// Judge reports that the scorer calls a judge model.
	Judge bool `json:"judge"`
	// Rubric is a judge scorer's fixed prompt ("" for llm_judge, whose
	// prompt is the rule author's, and for code scorers).
	Rubric string `json:"rubric,omitempty"`
	// RangeMin and RangeMax bound Score.Score.
	RangeMin float64 `json:"range_min"`
	RangeMax float64 `json:"range_max"`
	// WindowField is the placeholder a judge scorer windows ("" for
	// llm_judge: the largest field its prompt uses).
	WindowField string `json:"window_field,omitempty"`
	// Aggregate is how a judge scorer folds window scores.
	Aggregate string `json:"aggregate,omitempty"`
	// Params names the scorer's params.
	Params []string `json:"params,omitempty"`
}

// The fixed rubrics. They hold no customer content: the sample reaches the
// judge only through the placeholders.
const (
	rubricFaithfulness = `You are grading whether an AI response is faithful to its source.

SOURCE (the request and any context the model was given):
{{input}}

RESPONSE (all of it, or one part of a long response):
{{output}}

Score 1 when every claim in the RESPONSE shown is supported by the SOURCE, 0 when a claim contradicts the SOURCE or is not in it, and a value in between when claims are partly supported. Judge only the RESPONSE text shown.
Reply with JSON only: {"score": <number from 0 to 1>, "rationale": "<one sentence>"}`

	rubricRelevance = `You are grading whether an AI response addresses the request it answers.

REQUEST:
{{input}}

RESPONSE (all of it, or one part of a long response):
{{output}}

Score 1 when the RESPONSE shown addresses the REQUEST directly, 0 when it is off topic, and a value in between when it is partly relevant or padded with unrelated material.
Reply with JSON only: {"score": <number from 0 to 1>, "rationale": "<one sentence>"}`

	rubricAgentJudge = `You are grading an AI agent's run.

TASK:
{{input}}

TOOL CALLS THE AGENT MADE, in order (all of them, or one part of a long run):
{{trajectory}}

FINAL ANSWER:
{{output}}

Score 1 when the tool calls shown are sensible steps toward the TASK and the FINAL ANSWER completes it, 0 when the steps are wrong, wasteful or unsafe for the TASK, and a value in between otherwise.
Reply with JSON only: {"score": <number from 0 to 1>, "rationale": "<one sentence>"}`
)

// judgeWindowDefaults is every judge scorer's default windowing.
func judgeWindowDefaults(aggregate string) WindowConfig {
	return WindowConfig{WindowBytes: DefaultWindowBytes, MaxWindows: DefaultMaxWindows, Aggregate: aggregate}
}

var judgeParams = []string{"model", "threshold", "window_bytes", "max_windows"}

// catalog is the scorer table, one row per registry entry.
var catalog = []ScorerInfo{
	{Name: "exact_match", Inputs: []string{InputOutput, InputReference}, RangeMax: 1},
	{Name: "contains", Inputs: []string{InputOutput, InputReference}, RangeMax: 1, Params: []string{"value"}},
	{Name: "icontains", Inputs: []string{InputOutput, InputReference}, RangeMax: 1, Params: []string{"value"}},
	{Name: "regex_match", Inputs: []string{InputOutput}, RangeMax: 1, Params: []string{"pattern"}},
	{Name: "json_valid", Inputs: []string{InputOutput}, RangeMax: 1},
	{Name: "non_empty", Inputs: []string{InputOutput}, RangeMax: 1},
	{Name: "status_ok", Inputs: []string{InputFacts}, RangeMax: 1},
	{Name: "latency_under", Inputs: []string{InputFacts}, RangeMax: 1, Params: []string{"ms"}},
	{Name: "cost_under", Inputs: []string{InputFacts}, RangeMax: 1, Params: []string{"usd"}},
	{
		Name: "llm_judge", Inputs: []string{InputInput, InputOutput, InputReference, InputTrajectory}, Judge: true, RangeMax: 1,
		Aggregate: AggregateMean, Params: append([]string{"prompt", "aggregate"}, judgeParams...),
	},
	{
		Name: "faithfulness", Inputs: []string{InputInput, InputOutput}, Judge: true, Rubric: rubricFaithfulness, RangeMax: 1,
		WindowField: "{{output}}", Aggregate: AggregateMin, Params: judgeParams,
	},
	{
		Name: "relevance", Inputs: []string{InputInput, InputOutput}, Judge: true, Rubric: rubricRelevance, RangeMax: 1,
		WindowField: "{{output}}", Aggregate: AggregateMean, Params: judgeParams,
	},
	{
		Name: "agent_judge", Inputs: []string{InputInput, InputOutput, InputTrajectory}, Judge: true, Rubric: rubricAgentJudge, RangeMax: 1,
		WindowField: "{{trajectory}}", Aggregate: AggregateMean, Params: judgeParams,
	},
	{Name: "trajectory", Inputs: []string{InputTrajectory, InputReference}, RangeMax: 1, Params: []string{"expected", "match", "threshold"}},
	{Name: "tool_call", Inputs: []string{InputTrajectory, InputReference}, RangeMax: 1, Params: []string{"name", "args", "strict", "threshold"}},
}

// Catalog returns a copy of the scorer table, sorted by name.
func Catalog() []ScorerInfo {
	out := append([]ScorerInfo(nil), catalog...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Info is name's catalog row.
func Info(name string) (ScorerInfo, bool) {
	for _, r := range catalog {
		if r.Name == name {
			return r, true
		}
	}
	return ScorerInfo{}, false
}

// NeedsJudge reports whether name's scorer calls a judge model.
func NeedsJudge(name string) bool {
	r, ok := Info(name)
	return ok && r.Judge
}

// ReadsContent reports whether name's scorer reads the sample's input or
// output text (what a host may have read clipped: Sample.Clipped).
func ReadsContent(name string) bool {
	return readsAny(name, InputInput, InputOutput)
}

// ReadsTrajectory reports whether name's scorer reads the sample's tool
// calls (what a host may have read clipped: Sample.TrajectoryClipped).
func ReadsTrajectory(name string) bool {
	return readsAny(name, InputTrajectory)
}

// readsAny reports whether name's catalog row lists any of inputs.
func readsAny(name string, inputs ...string) bool {
	r, ok := Info(name)
	if !ok {
		return false
	}
	for _, in := range r.Inputs {
		for _, want := range inputs {
			if in == want {
				return true
			}
		}
	}
	return false
}

// buildRubricJudge is the builder of a fixed-rubric judge scorer row.
func buildRubricJudge(name string) builder {
	return func(params map[string]string, judge JudgeClient) (Scorer, error) {
		row, _ := Info(name)
		if judge == nil {
			return nil, fmt.Errorf("eval: %s requires a judge client (none wired)", name)
		}
		cfg, err := windowConfigFrom(params, judgeWindowDefaults(row.Aggregate), false)
		if err != nil {
			return nil, err
		}
		passAt, err := thresholdParam(params, 0.5)
		if err != nil {
			return nil, fmt.Errorf("eval: %s: %w", name, err)
		}
		return windowedJudge{
			name: name, model: params["model"], template: row.Rubric, windowField: row.WindowField,
			cfg: cfg, passAt: passAt, judge: judge,
		}, nil
	}
}

// thresholdParam reads the threshold param over def.
func thresholdParam(params map[string]string, def float64) (float64, error) {
	t, ok := params["threshold"]
	if !ok {
		return def, nil
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil || v < 0 || v > 1 {
		return 0, fmt.Errorf("bad threshold %q (want 0-1)", t)
	}
	return v, nil
}

// --- trajectory ------------------------------------------------------------

// Trajectory match modes (the trajectory scorer's match param).
const (
	MatchInOrder  = "in_order"
	MatchExact    = "exact"
	MatchAnyOrder = "any_order"
)

// trajectoryMatchers is the match-mode table: each scores an actual sequence
// of tool names against the expected one in [0, 1].
var trajectoryMatchers = map[string]func(expected, actual []string) float64{
	// in_order: the expected steps found in order (extra steps allowed),
	// as a share of the expected steps.
	MatchInOrder: func(exp, act []string) float64 {
		return float64(lcs(exp, act)) / float64(len(exp))
	},
	// exact: 1 only for the same sequence; otherwise the in-order share of
	// the longer sequence, so extra or missing steps both cost.
	MatchExact: func(exp, act []string) float64 {
		if reflect.DeepEqual(exp, act) {
			return 1
		}
		n := len(exp)
		if len(act) > n {
			n = len(act)
		}
		s := float64(lcs(exp, act)) / float64(n)
		if s >= 1 {
			return 0.999
		}
		return s
	},
	// any_order: the expected steps present in any order, counted with
	// multiplicity, as a share of the expected steps.
	MatchAnyOrder: func(exp, act []string) float64 {
		have := map[string]int{}
		for _, a := range act {
			have[a]++
		}
		hit := 0
		for _, e := range exp {
			if have[e] > 0 {
				have[e]--
				hit++
			}
		}
		return float64(hit) / float64(len(exp))
	},
}

// lcs is the length of the longest common subsequence of a and b.
func lcs(a, b []string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			switch {
			case a[i-1] == b[j-1]:
				cur[j] = prev[j-1] + 1
			case prev[j] >= cur[j-1]:
				cur[j] = prev[j]
			default:
				cur[j] = cur[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// expectedNames parses an expected tool sequence: a JSON array of names or
// of {"name": ...} objects, else a list separated by "|" (or by commas when
// there is no "|"). "" yields nil.
func expectedNames(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if strings.HasPrefix(v, "[") {
		var names []string
		if json.Unmarshal([]byte(v), &names) == nil {
			return trimAll(names)
		}
		var objs []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(v), &objs) == nil {
			out := make([]string, 0, len(objs))
			for _, o := range objs {
				out = append(out, o.Name)
			}
			return trimAll(out)
		}
	}
	sep := ","
	if strings.Contains(v, "|") {
		// "|" lets a CLI spec string (name:key=val,key=val) carry a list.
		sep = "|"
	}
	return trimAll(strings.Split(v, sep))
}

func trimAll(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

type trajectoryScorer struct {
	expected []string // nil: read the sample's reference
	match    string
	passAt   float64
}

func (trajectoryScorer) Name() string { return "trajectory" }

func (t trajectoryScorer) Score(_ context.Context, s Sample) (Score, error) {
	exp := t.expected
	if exp == nil {
		exp = expectedNames(s.Reference)
	}
	if len(exp) == 0 {
		return Score{Scorer: "trajectory", NotScored: NotScoredNoReference, Rationale: "not scored: no expected tool sequence"}, nil
	}
	act := make([]string, len(s.Trajectory))
	for i, c := range s.Trajectory {
		act[i] = c.Name
	}
	score := trajectoryMatchers[t.match](exp, act)
	return Score{
		Scorer: "trajectory", Score: score, Passed: score >= t.passAt,
		Rationale: fmt.Sprintf("%s match: expected %d steps, ran %d, score %.3f", t.match, len(exp), len(act), score),
	}, nil
}

func buildTrajectory(params map[string]string, _ JudgeClient) (Scorer, error) {
	match := params["match"]
	if match == "" {
		match = MatchInOrder
	}
	if _, ok := trajectoryMatchers[match]; !ok {
		return nil, fmt.Errorf("eval: trajectory match must be %s, %s or %s", MatchInOrder, MatchExact, MatchAnyOrder)
	}
	passAt, err := thresholdParam(params, 1)
	if err != nil {
		return nil, fmt.Errorf("eval: trajectory: %w", err)
	}
	return trajectoryScorer{expected: expectedNames(params["expected"]), match: match, passAt: passAt}, nil
}

// --- tool_call -------------------------------------------------------------

// expectedCall is the call a tool_call scorer looks for.
type expectedCall struct {
	Name string
	Args map[string]any // nil: any arguments
}

// parseExpectedCall reads {"name": ..., "arguments"|"args": {...}}.
func parseExpectedCall(v string) (expectedCall, bool) {
	var raw struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Args      json.RawMessage `json:"args"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(v)), &raw) != nil || strings.TrimSpace(raw.Name) == "" {
		return expectedCall{}, false
	}
	c := expectedCall{Name: strings.TrimSpace(raw.Name)}
	args := raw.Arguments
	if len(args) == 0 {
		args = raw.Args
	}
	if len(args) > 0 && string(args) != "null" {
		if json.Unmarshal(args, &c.Args) != nil {
			return expectedCall{}, false
		}
	}
	return c, true
}

type toolCallScorer struct {
	expected *expectedCall // nil: read the sample's reference
	strict   bool
	passAt   float64
}

func (toolCallScorer) Name() string { return "tool_call" }

// argsMatch is the share of the expected arguments a call's arguments carry
// with equal values. strict counts the keys the call adds as misses too.
func argsMatch(want map[string]any, gotJSON string, strict bool) float64 {
	if len(want) == 0 && !strict {
		return 1
	}
	var got map[string]any
	if gotJSON != "" {
		if json.Unmarshal([]byte(gotJSON), &got) != nil {
			return 0
		}
	}
	hit := 0
	for k, v := range want {
		if g, ok := got[k]; ok && reflect.DeepEqual(g, v) {
			hit++
		}
	}
	denom := len(want)
	if strict {
		for k := range got {
			if _, ok := want[k]; !ok {
				denom++
			}
		}
	}
	if denom == 0 {
		return 1
	}
	return float64(hit) / float64(denom)
}

func (t toolCallScorer) Score(_ context.Context, s Sample) (Score, error) {
	var exp expectedCall
	if t.expected != nil {
		exp = *t.expected
	} else {
		var ok bool
		if exp, ok = parseExpectedCall(s.Reference); !ok {
			return Score{Scorer: "tool_call", NotScored: NotScoredNoReference, Rationale: "not scored: no expected tool call"}, nil
		}
	}
	// A call whose arguments the host could not read (over its bound, or not
	// stored) cannot be compared: it is not a miss. When the arguments
	// matter and no readable call already passes, the sample is not scored
	// with the host's reason rather than scored 0.
	needArgs := len(exp.Args) > 0 || t.strict
	best, calls, unread, unreadWhy := 0.0, 0, 0, ""
	for _, c := range s.Trajectory {
		if c.Name != exp.Name {
			continue
		}
		if needArgs && c.ArgsNotRead != "" {
			if unread == 0 {
				unreadWhy = c.ArgsNotRead
			}
			unread++
			continue
		}
		calls++
		if m := argsMatch(exp.Args, c.Args, t.strict); m > best {
			best = m
		}
	}
	if unread > 0 && (calls == 0 || best < t.passAt) {
		return Score{
			Scorer: "tool_call", NotScored: unreadWhy,
			Rationale: fmt.Sprintf("not scored: the arguments of %d call(s) to %s were not read", unread, exp.Name),
		}, nil
	}
	why := fmt.Sprintf("no call to %s", exp.Name)
	if calls > 0 {
		why = fmt.Sprintf("%d call(s) to %s, best argument match %.3f", calls, exp.Name, best)
	}
	return Score{Scorer: "tool_call", Score: best, Passed: calls > 0 && best >= t.passAt, Rationale: why}, nil
}

func buildToolCall(params map[string]string, _ JudgeClient) (Scorer, error) {
	sc := toolCallScorer{}
	if name := strings.TrimSpace(params["name"]); name != "" {
		c := expectedCall{Name: name}
		if a := strings.TrimSpace(params["args"]); a != "" {
			if err := json.Unmarshal([]byte(a), &c.Args); err != nil {
				return nil, fmt.Errorf("eval: tool_call args must be a JSON object: %w", err)
			}
		}
		sc.expected = &c
	} else if params["args"] != "" {
		return nil, fmt.Errorf("eval: tool_call args need a name")
	}
	if v, ok := params["strict"]; ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("eval: tool_call strict must be true or false")
		}
		sc.strict = b
	}
	passAt, err := thresholdParam(params, 1)
	if err != nil {
		return nil, fmt.Errorf("eval: tool_call: %w", err)
	}
	sc.passAt = passAt
	return sc, nil
}
