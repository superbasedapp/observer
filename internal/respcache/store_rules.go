package respcache

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Usage is a stored answer's token counts: what the original call reported,
// which a hit books again (usage_source = cache).
type Usage struct {
	InputTokens      int  `json:"input_tokens"`
	OutputTokens     int  `json:"output_tokens"`
	CacheReadTokens  int  `json:"cache_read_tokens"`
	CacheWriteTokens int  `json:"cache_write_tokens"`
	InputGross       bool `json:"input_gross"`
}

// Billable is the token count a hit books.
func (u Usage) Billable() int64 {
	return int64(u.InputTokens) + int64(u.OutputTokens) + int64(u.CacheReadTokens) + int64(u.CacheWriteTokens)
}

// Outcome is a forwarded answer offered for storage.
type Outcome struct {
	StatusCode  int
	ContentType string
	Body        []byte
	Usage       Usage
	// Streaming is the answer's shape (an event stream).
	Streaming bool
	// Terminal is true when the answer reached its end; Aborted when the
	// guard or the client ended it early.
	Terminal, Aborted bool
	// GuardFlagged is true when the output guard flagged the answer (an
	// observe-mode hit): it is never stored.
	GuardFlagged bool
}

// Not-storable reasons (StoreDecision). Closed vocabulary, one test each.
const (
	SkipStatus       = "status_not_2xx"
	SkipIncomplete   = "incomplete"
	SkipGuardFlagged = "guard_flagged"
	SkipEmpty        = "empty_body"
	SkipTooLarge     = "body_too_large"
	SkipNoUsage      = "no_usage"
	SkipShape        = "shape_mismatch"
	SkipRefusal      = "refusal"
	SkipTruncated    = "truncated"
)

// MaxStoredBodyBytes bounds a stored answer.
const MaxStoredBodyBytes = 4 << 20

// storeRule is one row of the storage table: the answer is not stored when
// skip holds.
type storeRule struct {
	reason string
	skip   func(o Outcome, want bool, facts answerFacts) bool
}

// storeRules is the ordered storage table (poisoning controls, review F-15):
// errors, refusals, guard-flagged and truncated answers are never stored.
var storeRules = []storeRule{
	{SkipStatus, func(o Outcome, _ bool, _ answerFacts) bool { return o.StatusCode < 200 || o.StatusCode > 299 }},
	{SkipIncomplete, func(o Outcome, _ bool, _ answerFacts) bool { return !o.Terminal || o.Aborted }},
	{SkipGuardFlagged, func(o Outcome, _ bool, _ answerFacts) bool { return o.GuardFlagged }},
	{SkipEmpty, func(o Outcome, _ bool, _ answerFacts) bool { return len(o.Body) == 0 }},
	{SkipTooLarge, func(o Outcome, _ bool, _ answerFacts) bool { return len(o.Body) > MaxStoredBodyBytes }},
	{SkipNoUsage, func(o Outcome, _ bool, _ answerFacts) bool { return o.Usage.Billable() <= 0 }},
	{SkipShape, func(o Outcome, want bool, _ answerFacts) bool { return o.Streaming != want }},
	{SkipRefusal, func(_ Outcome, _ bool, f answerFacts) bool { return f.refusal || f.undecodable }},
	{SkipTruncated, func(_ Outcome, _ bool, f answerFacts) bool { return f.truncated }},
}

// StoreDecision reports whether o may be stored as the answer to a request
// whose stream flag is wantStreaming, and if not, why.
func StoreDecision(o Outcome, wantStreaming bool) (ok bool, reason string) {
	facts := scanAnswer(o.Body, o.Streaming)
	for _, r := range storeRules {
		if r.skip(o, wantStreaming, facts) {
			return false, r.reason
		}
	}
	return true, ""
}

// stopValues maps a finish / stop reason's value to what it means. Values
// not listed are a normal end. Anthropic's pause_turn (a long server-tool
// turn the client must continue) is not a whole answer either: it reads as
// truncated, so it is never stored (W2M-61 ruling 3).
var stopValues = map[string]string{
	"length": SkipTruncated, "max_tokens": SkipTruncated, "MAX_TOKENS": SkipTruncated,
	"max_output_tokens": SkipTruncated, "model_context_window_exceeded": SkipTruncated,
	"pause_turn":     SkipTruncated,
	"content_filter": SkipRefusal, "refusal": SkipRefusal, "SAFETY": SkipRefusal,
	"RECITATION": SkipRefusal, "PROHIBITED_CONTENT": SkipRefusal, "BLOCKLIST": SkipRefusal,
	"SPII": SkipRefusal, "IMAGE_SAFETY": SkipRefusal, "OTHER": SkipRefusal,
}

// stopKeys are the keys that carry a finish or stop reason, per wire shape.
var stopKeys = map[string]bool{"finish_reason": true, "stop_reason": true, "finishReason": true}

// answerFacts is what scanning an answer found.
type answerFacts struct {
	refusal, truncated, undecodable bool
	model                           string
}

// scanAnswer walks a JSON answer, or each data: event of a stream, for stop
// reasons, refusals, an incomplete status and the answering model.
func scanAnswer(body []byte, streaming bool) answerFacts {
	var f answerFacts
	visit := func(doc []byte) {
		dec := json.NewDecoder(bytes.NewReader(doc))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			f.undecodable = true
			return
		}
		walkAnswer(v, &f, 0)
	}
	if !streaming {
		visit(body)
		return f
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), MaxStoredBodyBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		visit([]byte(data))
	}
	if sc.Err() != nil {
		f.undecodable = true
	}
	return f
}

func walkAnswer(v any, f *answerFacts, depth int) {
	if depth > 16 {
		return
	}
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			walkAnswer(it, f, depth+1)
		}
	case map[string]any:
		for k, val := range t {
			s, isStr := val.(string)
			switch {
			case stopKeys[k] && isStr:
				switch stopValues[s] {
				case SkipTruncated:
					f.truncated = true
				case SkipRefusal:
					f.refusal = true
				}
			case k == "refusal" && isStr && s != "":
				f.refusal = true
			case k == "status" && isStr && s == "incomplete":
				f.truncated = true
			case k == "incomplete_details" && val != nil:
				f.truncated = true
			case (k == "model" || k == "modelVersion") && isStr && f.model == "":
				f.model = s
			}
			walkAnswer(val, f, depth+1)
		}
	}
}

// AnsweredModel is the model an answer names, "" when it names none.
func AnsweredModel(body []byte, streaming bool) string {
	return scanAnswer(body, streaming).model
}

// datedSuffix matches a dated or numbered snapshot of a requested model:
// gpt-4o -> gpt-4o-2024-08-06, a model -> model-20241022, model -> model-001.
var datedSuffix = regexp.MustCompile(`^-(\d{4}-\d{2}-\d{2}|\d{8}|\d{3})$`)

// Model-resolution outcomes (StoredModel).
const (
	ModelRequested = "requested"
	ModelSnapshot  = "snapshot"
	ModelOther     = "other"
	ModelUnknown   = "unknown"
)

// modelRule is one row of the stored-model table.
type modelRule struct {
	name  string
	match func(requested, answered string) bool
	model func(requested, answered string) string
}

// modelRules decide which model an answer is stored under (brief scope 1:
// a hit is served only for the model that produced the answer). The lookup
// uses the plan's first attempt's model, so an answer a fallback model gave
// is stored under that model and never served to a request for the first.
var modelRules = []modelRule{
	{ModelUnknown, func(_, a string) bool { return a == "" }, func(_, _ string) string { return "" }},
	{ModelRequested, func(r, a string) bool { return a == r }, func(r, _ string) string { return r }},
	{ModelSnapshot, func(r, a string) bool {
		return strings.HasPrefix(a, r) && datedSuffix.MatchString(a[len(r):])
	}, func(r, _ string) string { return r }},
	{ModelOther, func(_, _ string) bool { return true }, func(_, a string) string { return a }},
}

// StoredModel returns the model an answer is stored under and the rule that
// decided it; "" (rule unknown) means the answer is not stored.
func StoredModel(requested, answered string) (model, rule string) {
	for _, r := range modelRules {
		if r.match(requested, answered) {
			return r.model(requested, answered), r.name
		}
	}
	return "", ModelUnknown
}
