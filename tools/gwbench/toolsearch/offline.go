package toolsearch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// Labels and rules every report states.
const (
	// Label is the comparability label of the schema-token number (benchmark
	// plan T17): our own suite, never "better than" a vendor's.
	Label = "first to publish on our own suite (not a beat)"
	// TraceRule states the scripted task trace.
	TraceRule = "per task: 1 search_tools call (k=5), then 1 call of the found tool (call_tool in search mode, call() inside execute_code in code mode); " +
		"10 tasks per size, targets spread evenly over the first N tools; query = the target name's words after the first (odd tasks add the first word)"
	// TokenRule states what a per-turn number counts.
	TokenRule = "tokens per turn (sbo-bytes4-v1 = ceil(bytes/4) of the compact {name, description, inputSchema} per tool): " +
		"full = every tool's descriptor; search = the search_tools and call_tool descriptors + the mean search_tools answer; " +
		"code = the search_tools and execute_code descriptors + the same answer. The answer is counted on every turn " +
		"(conservative: the first turn has not seen it yet). The found tool's own result is the same in every mode and is not counted; " +
		"execute_code's code argument is model output and is not counted"
	// SuccessNote states that task success is not measured here.
	SuccessNote = "not measured: task success, wall time and cost per success run later, when plan decision D-22 names a model and a budget " +
		"(tools/gwbench/toolsearch/TASK_SUCCESS_DESIGN.md); no model is called"
)

// DefaultSizes are the catalogue sizes reported (benchmark cell D3 and T17's
// 508).
var DefaultSizes = []int{10, 100, 500, 508}

// TasksPerSize is the trace's task count at every size (fewer when the
// catalogue is smaller).
const TasksPerSize = 10

// Task is one scripted task of the trace.
type Task struct {
	Query  string   `json:"query"`
	Target string   `json:"target"`
	Hits   []string `json:"hits"`
	// Found reports whether the target was among the hits.
	Found bool `json:"found"`
	// ResultTokens are the tokens of the search_tools answer text.
	ResultTokens int64 `json:"result_tokens"`
}

// TraceSize is the trace at one catalogue size.
type TraceSize struct {
	Tools int    `json:"tools"`
	Tasks []Task `json:"tasks"`
}

// Trace is the scripted trace with its answers (trace.json).
type Trace struct {
	Tokenizer string      `json:"tokenizer"`
	Fixture   string      `json:"fixture"`
	K         int         `json:"k"`
	Rule      string      `json:"rule"`
	Sizes     []TraceSize `json:"sizes"`
	// CapProbes are not part of the benchmark: at the largest size, one
	// exact-name query per tool whose descriptor exceeds MaxResultBytes, so
	// the gateway's cross-check also covers the per-hit byte cap.
	CapProbes *TraceSize `json:"cap_probes,omitempty"`
}

// VirtualTokens are the virtual descriptors' schema tokens.
type VirtualTokens struct {
	SearchTools int64 `json:"search_tools"`
	CallTool    int64 `json:"call_tool"`
	ExecuteCode int64 `json:"execute_code"`
}

// SizeResult is the offline result at one catalogue size.
type SizeResult struct {
	Tools               int     `json:"tools"`
	FullTokensPerTurn   int64   `json:"full_tokens_per_turn"`
	SearchTokensPerTurn int64   `json:"search_tokens_per_turn"`
	CodeTokensPerTurn   int64   `json:"code_tokens_per_turn"`
	SearchReductionPct  float64 `json:"search_reduction_pct"`
	CodeReductionPct    float64 `json:"code_reduction_pct"`
	// SearchAnswerTokens is the mean search_tools answer, rounded up.
	SearchAnswerTokens int64 `json:"search_answer_tokens"`
	Tasks              int   `json:"tasks"`
	TargetInHits       int   `json:"target_in_hits"`
}

// Result is `gwbench toolsearch offline`'s results.json.
type Result struct {
	Test          string        `json:"test"`
	Cell          string        `json:"cell"`
	Label         string        `json:"label"`
	Tokenizer     string        `json:"tokenizer"`
	Fixture       string        `json:"fixture"`
	FixtureTools  int           `json:"fixture_tools"`
	FixtureSHA256 string        `json:"fixture_sha256"`
	TokenRule     string        `json:"token_rule"`
	Trace         string        `json:"trace"`
	K             int           `json:"k"`
	Virtual       VirtualTokens `json:"virtual_tokens"`
	Sizes         []SizeResult  `json:"sizes"`
	Success       string        `json:"success"`
}

// namedElems returns the fixture's named descriptors with their raw bytes,
// in file order.
func namedElems(fixture []byte) ([]Descriptor, []json.RawMessage, error) {
	var elems []json.RawMessage
	if err := json.Unmarshal(fixture, &elems); err != nil {
		return nil, nil, fmt.Errorf("toolsearch: fixture: %w", err)
	}
	var ds []Descriptor
	var raws []json.RawMessage
	for _, e := range elems {
		one, err := ParseDescriptors(append(append([]byte("["), e...), ']'))
		if err != nil {
			return nil, nil, err
		}
		if len(one) == 1 {
			ds = append(ds, one[0])
			raws = append(raws, e)
		}
	}
	return ds, raws, nil
}

// queryFor is the trace's query for a target name (TraceRule).
func queryFor(name string, task int) string {
	toks := identTokens(name)
	if len(toks) <= 1 {
		return strings.Join(toks, " ")
	}
	q := append([]string{}, toks[1:]...)
	if task%2 == 1 {
		q = append(q, toks[0])
	}
	return strings.Join(q, " ")
}

// pct is the reduction of mode against full, in percent to one decimal.
func pct(full, mode int64) float64 {
	if full <= 0 {
		return 0
	}
	return math.Round(1000*(1-float64(mode)/float64(full))) / 10
}

// Offline computes T17/D3 over a fixture at the given sizes (sizes larger
// than the fixture are skipped). fixtureName is recorded in the result.
func Offline(fixture []byte, fixtureName string, sizes []int) (Result, Trace, error) {
	ds, raws, err := namedElems(fixture)
	if err != nil {
		return Result{}, Trace{}, err
	}
	vd, err := VirtualDescriptors()
	if err != nil {
		return Result{}, Trace{}, err
	}
	var vt VirtualTokens
	for _, row := range []struct {
		name string
		dst  *int64
	}{{ToolSearchTools, &vt.SearchTools}, {ToolCallTool, &vt.CallTool}, {ToolExecuteCode, &vt.ExecuteCode}} {
		if *row.dst, err = DescriptorTokens(vd[row.name]); err != nil {
			return Result{}, Trace{}, err
		}
	}
	sum := sha256.Sum256(fixture)
	res := Result{
		Test: "T17", Cell: "D3", Label: Label, Tokenizer: TokenizerVersion,
		Fixture: fixtureName, FixtureTools: len(ds), FixtureSHA256: hex.EncodeToString(sum[:]),
		TokenRule: TokenRule, Trace: TraceRule, K: DefaultK, Virtual: vt, Success: SuccessNote,
	}
	tr := Trace{Tokenizer: TokenizerVersion, Fixture: fixtureName, K: DefaultK, Rule: TraceRule}
	for _, n := range sizes {
		if n <= 0 || n > len(ds) {
			continue
		}
		arr, err := json.Marshal(raws[:n])
		if err != nil {
			return Result{}, Trace{}, err
		}
		full, err := CatalogTokensJSON(arr)
		if err != nil {
			return Result{}, Trace{}, err
		}
		ix := NewIndex(ds[:n])
		vis := make(map[string]bool, n)
		for _, d := range ds[:n] {
			vis[d.Name] = true
		}
		tasks := TasksPerSize
		if n < tasks {
			tasks = n
		}
		ts := TraceSize{Tools: n}
		var answers int64
		found := 0
		for t := 0; t < tasks; t++ {
			target := ds[t*n/tasks].Name
			task := runTask(ix, vis, queryFor(target, t), target)
			if task.Found {
				found++
			}
			answers += task.ResultTokens
			ts.Tasks = append(ts.Tasks, task)
		}
		if tr.CapProbes == nil || n > tr.CapProbes.Tools {
			tr.CapProbes = capProbes(ix, vis, ds[:n])
		}
		mean := (answers + int64(tasks) - 1) / int64(tasks)
		sr := SizeResult{
			Tools: n, FullTokensPerTurn: full,
			SearchTokensPerTurn: vt.SearchTools + vt.CallTool + mean,
			CodeTokensPerTurn:   vt.SearchTools + vt.ExecuteCode + mean,
			SearchAnswerTokens:  mean, Tasks: tasks, TargetInHits: found,
		}
		sr.SearchReductionPct = pct(full, sr.SearchTokensPerTurn)
		sr.CodeReductionPct = pct(full, sr.CodeTokensPerTurn)
		res.Sizes = append(res.Sizes, sr)
		tr.Sizes = append(tr.Sizes, ts)
	}
	if len(res.Sizes) == 0 {
		return Result{}, Trace{}, errors.New("toolsearch: no requested size fits the fixture")
	}
	if tr.CapProbes != nil && len(tr.CapProbes.Tasks) == 0 {
		tr.CapProbes = nil
	}
	return res, tr, nil
}

// runTask answers one scripted search.
func runTask(ix *Index, vis map[string]bool, query, target string) Task {
	hits := ix.Search(query, DefaultK, vis)
	task := Task{Query: query, Target: target, Hits: []string{}, ResultTokens: Tokens(ResultJSON(hits, ""))}
	for _, h := range hits {
		task.Hits = append(task.Hits, h.Name)
		task.Found = task.Found || h.Name == target
	}
	return task
}

// capProbes searches each tool whose hit exceeds MaxResultBytes by its exact
// name (see Trace.CapProbes).
func capProbes(ix *Index, vis map[string]bool, ds []Descriptor) *TraceSize {
	ts := &TraceSize{Tools: len(ds)}
	for _, d := range ds {
		if hitSize(Hit{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema}) > MaxResultBytes {
			ts.Tasks = append(ts.Tasks, runTask(ix, vis, d.Name, d.Name))
		}
	}
	return ts
}

// WriteTable prints an offline result.
func WriteTable(w io.Writer, r Result) {
	fmt.Fprintf(w, "T17 / cell D3: MCP schema tokens per turn, catalogue modes full vs search vs code (offline, no model)\n")
	fmt.Fprintf(w, "label: %s\n", r.Label)
	fmt.Fprintf(w, "fixture: %s (%d synthetic tools, sha256 %s)\n", r.Fixture, r.FixtureTools, r.FixtureSHA256)
	fmt.Fprintf(w, "virtual descriptors: search_tools %d, call_tool %d, execute_code %d tokens\n", r.Virtual.SearchTools, r.Virtual.CallTool, r.Virtual.ExecuteCode)
	fmt.Fprintf(w, "trace: %s\n", r.Trace)
	fmt.Fprintf(w, "rule: %s\n\n", r.TokenRule)
	fmt.Fprintf(w, "%6s %11s %12s %9s %10s %9s %8s %14s\n", "tools", "full/turn", "search/turn", "reduction", "code/turn", "reduction", "answer", "target in hits")
	for _, s := range r.Sizes {
		fmt.Fprintf(w, "%6d %11d %12d %8.1f%% %10d %8.1f%% %8d %11d/%d\n",
			s.Tools, s.FullTokensPerTurn, s.SearchTokensPerTurn, s.SearchReductionPct, s.CodeTokensPerTurn, s.CodeReductionPct, s.SearchAnswerTokens, s.TargetInHits, s.Tasks)
	}
	fmt.Fprintf(w, "\nsuccess: %s\n", r.Success)
}

// MarshalIndent renders a result or trace as the committed files are
// written: two-space indent, trailing newline.
func MarshalIndent(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
