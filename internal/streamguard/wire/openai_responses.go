package wire

import "strings"

// The OpenAI Responses wire. A stream is typed events ("response.*", the SSE
// event name equal to the data's "type") with sequence numbers; text arrives
// as ".delta" events and is restated whole by ".done" events and by the final
// response.completed. A body is one "response" object with an output array.

var (
	// respEventKnown are the keys every Responses event may carry beside its
	// own payload key.
	respEventKnown = []string{
		"type", "sequence_number", "item_id", "output_index",
		"content_index", "summary_index", "obfuscation",
	}
	// respObjectKnown are a response object's keys. Only "output" is model
	// output; the rest echo the request's configuration (instructions,
	// tools) or are metadata. error is not known: a failed response's
	// message is undecoded.
	respObjectKnown = keySet("id", "object", "created_at", "status", "background", "completed_at",
		"incomplete_details", "instructions", "max_output_tokens", "max_tool_calls", "model",
		"output", "parallel_tool_calls", "previous_response_id", "prompt_cache_key",
		"prompt_cache_retention", "reasoning", "safety_identifier", "service_tier", "store",
		"temperature", "text", "tool_choice", "tools", "top_logprobs", "top_p", "truncation",
		"usage", "user", "metadata", "prompt", "frequency_penalty", "presence_penalty",
		"conversation", "billing")
	respMessageKnown   = keySet("id", "type", "status", "role", "content", "phase")
	respFuncCallKnown  = keySet("id", "type", "status", "name", "arguments", "call_id")
	respReasoningKnown = keySet("id", "type", "status", "summary", "encrypted_content")
	// respPartKnown are an output content part's keys. annotations and
	// logprobs are not known: when they carry text the event is undecoded.
	respPartKnown = keySet("type", "text", "refusal")
)

// respPartTypes maps a content part type to its part type and text key.
var respPartTypes = map[string]struct {
	typ PartType
	key string
}{
	"output_text":  {PartText, "text"},
	"refusal":      {PartRefusal, "refusal"},
	"summary_text": {PartReasoning, "text"},
}

// respDeltaRow is one ".delta" or ".done" event that carries a part's text:
// the part type, the index key that names the part, and the key that holds
// the text.
type respDeltaRow struct {
	typ      PartType
	indexKey string // "" = index 0 (a function call is one part per item)
	textKey  string
	done     bool
}

// respDeltaRows are the ".delta" and ".done" events that carry a part's
// text, keyed by event type.
var respDeltaRows = map[string]respDeltaRow{
	"response.output_text.delta":             {PartText, "content_index", "delta", false},
	"response.output_text.done":              {PartText, "content_index", "text", true},
	"response.refusal.delta":                 {PartRefusal, "content_index", "delta", false},
	"response.refusal.done":                  {PartRefusal, "content_index", "refusal", true},
	"response.function_call_arguments.delta": {PartToolCall, "", "delta", false},
	"response.function_call_arguments.done":  {PartToolCall, "", "arguments", true},
	"response.reasoning_summary_text.delta":  {PartReasoning, "summary_index", "delta", false},
	"response.reasoning_summary_text.done":   {PartReasoning, "summary_index", "text", true},
}

func respKnown(extra ...string) map[string]bool {
	return keySet(append(append([]string(nil), respEventKnown...), extra...)...)
}

func responsesSniff(obj map[string]any, event string, body bool) bool {
	if body {
		o, _ := str(obj, "object")
		return o == "response"
	}
	t, _ := str(obj, "type")
	return strings.HasPrefix(t, "response.") && (event == "" || event == t)
}

func responsesStream(_ *streamState, ev Event, obj map[string]any) Event {
	t, _ := str(obj, "type")
	if ev.Name != "" && ev.Name != t {
		return undecoded(ev, "event name and data type differ")
	}
	oi, _ := num(obj, "output_index")
	if row, ok := respDeltaRows[t]; ok {
		return respDelta(ev, obj, oi, row)
	}
	switch t {
	case "keepalive":
		// A keepalive the Responses API sends on a long wait: framing,
		// so a holding guard does not take it for the answer's first
		// content (E2E-14).
		if k := unmodelled(obj, respKnown()); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		ev.Class = ClassFraming
		return ev
	case "response.created", "response.in_progress", "response.queued":
		if k := unmodelled(obj, respKnown("response")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		r, ok := object(obj, "response")
		if !ok {
			return undecoded(ev, "response is not an object")
		}
		if k := unmodelled(r, respObjectKnown); k != "" {
			return undecoded(ev, "unmodelled response field "+k)
		}
		if carriesText(r["output"]) {
			return undecoded(ev, "response output before completion")
		}
		ev.Class = ClassFraming
		return ev
	case "response.completed", "response.incomplete", "response.failed":
		if k := unmodelled(obj, respKnown("response")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		r, ok := object(obj, "response")
		if !ok {
			return undecoded(ev, "response is not an object")
		}
		if k := unmodelled(r, respObjectKnown); k != "" {
			return undecoded(ev, "unmodelled response field "+k)
		}
		deltas, why := respOutput(r, path("response"))
		if why != "" {
			return undecoded(ev, why)
		}
		ev.Deltas = deltas
		ev.DoneAll = true
		ev.Class = ClassContent
		return ev
	case "response.output_item.added", "response.output_item.done":
		if k := unmodelled(obj, respKnown("item")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		item, ok := object(obj, "item")
		if !ok {
			return undecoded(ev, "item is not an object")
		}
		done := t == "response.output_item.done"
		deltas, why := respItem(item, oi, done, path("item"))
		if why != "" {
			return undecoded(ev, why)
		}
		ev.Deltas = deltas
		return content(ev)
	case "response.content_part.added", "response.content_part.done",
		"response.reasoning_summary_part.added", "response.reasoning_summary_part.done":
		if k := unmodelled(obj, respKnown("part")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		part, ok := object(obj, "part")
		if !ok {
			return undecoded(ev, "part is not an object")
		}
		key := "content_index"
		if strings.HasPrefix(t, "response.reasoning_summary_part.") {
			key = "summary_index"
		}
		idx, ok := num(obj, key)
		if !ok {
			return undecoded(ev, "event without "+key)
		}
		done := strings.HasSuffix(t, ".done")
		d, why := respPart(part, oi, idx, done, path("part"))
		if why != "" {
			return undecoded(ev, why)
		}
		ev.Deltas = []Delta{d}
		return content(ev)
	}
	return undecoded(ev, "event type "+t)
}

// respDelta decodes a ".delta" or ".done" event of one respDeltaRows row:
// one part's text, appended (a delta) or restated whole (a done).
func respDelta(ev Event, obj map[string]any, oi int, row respDeltaRow) Event {
	known := respKnown(row.textKey)
	if row.typ == PartToolCall {
		known["name"] = true
	}
	if k := unmodelled(obj, known); k != "" {
		return undecoded(ev, "unmodelled field "+k)
	}
	idx := 0
	if row.indexKey != "" {
		var ok bool
		if idx, ok = num(obj, row.indexKey); !ok {
			return undecoded(ev, "event without "+row.indexKey)
		}
	}
	text, ok := str(obj, row.textKey)
	if !ok {
		return undecoded(ev, row.textKey+" is not a string")
	}
	d := Delta{
		Ref: PartRef{Choice: oi, Index: idx, Type: row.typ}, Text: text,
		Snapshot: row.done, Done: row.done, Path: path(row.textKey),
	}
	d.Name, _ = str(obj, "name")
	ev.Deltas = []Delta{d}
	return content(ev)
}

func responsesBody(ev Event, obj map[string]any) Event {
	if k := unmodelled(obj, respObjectKnown); k != "" {
		return undecoded(ev, "unmodelled response field "+k)
	}
	deltas, why := respOutput(obj, nil)
	if why != "" {
		return undecoded(ev, why)
	}
	ev.Deltas = deltas
	ev.DoneAll = true
	ev.Class = ClassContent
	return ev
}

// respOutput decodes a response object's output array as snapshots.
func respOutput(r map[string]any, base []any) ([]Delta, string) {
	items, _ := array(r, "output")
	var out []Delta
	for i, it := range items {
		im, ok := it.(map[string]any)
		if !ok {
			return nil, "output item is not an object"
		}
		ds, why := respItem(im, i, true, append(append([]any(nil), base...), "output", i))
		if why != "" {
			return nil, why
		}
		out = append(out, ds...)
	}
	return out, ""
}

// respItem decodes one output item. An added item opens its parts (usually
// empty); a done item restates each part whole.
func respItem(item map[string]any, oi int, done bool, base []any) ([]Delta, string) {
	it, _ := str(item, "type")
	sub := func(elems ...any) []any { return append(append([]any(nil), base...), elems...) }
	switch it {
	case "message":
		if k := unmodelled(item, respMessageKnown); k != "" {
			return nil, "unmodelled message field " + k
		}
		parts, _ := array(item, "content")
		var out []Delta
		for ci, p := range parts {
			pm, ok := p.(map[string]any)
			if !ok {
				return nil, "content part is not an object"
			}
			d, why := respPart(pm, oi, ci, done, sub("content", ci))
			if why != "" {
				return nil, why
			}
			out = append(out, d)
		}
		return out, ""
	case "function_call":
		if k := unmodelled(item, respFuncCallKnown); k != "" {
			return nil, "unmodelled function call field " + k
		}
		d := Delta{Ref: PartRef{Choice: oi, Index: 0, Type: PartToolCall}, Snapshot: done, Done: done}
		d.Name, _ = str(item, "name")
		if args, ok := str(item, "arguments"); ok {
			d.Text = args
			d.Path = sub("arguments")
		}
		return []Delta{d}, ""
	case "reasoning":
		if k := unmodelled(item, respReasoningKnown); k != "" {
			return nil, "unmodelled reasoning field " + k
		}
		sums, _ := array(item, "summary")
		var out []Delta
		for si, s := range sums {
			sm, ok := s.(map[string]any)
			if !ok {
				return nil, "summary part is not an object"
			}
			d, why := respPart(sm, oi, si, done, sub("summary", si))
			if why != "" {
				return nil, why
			}
			out = append(out, d)
		}
		return out, ""
	}
	return nil, "output item type " + it
}

// respPart decodes one content or summary part. An added part's text (often
// "") opens the part; a done part's text is a snapshot.
func respPart(pm map[string]any, oi, idx int, done bool, base []any) (Delta, string) {
	pt, _ := str(pm, "type")
	row, ok := respPartTypes[pt]
	if !ok {
		return Delta{}, "content part type " + pt
	}
	if k := unmodelled(pm, respPartKnown); k != "" {
		return Delta{}, "unmodelled content part field " + k
	}
	d := Delta{Ref: PartRef{Choice: oi, Index: idx, Type: row.typ}, Snapshot: done, Done: done}
	if s, ok := str(pm, row.key); ok {
		d.Text = s
		d.Path = append(append([]any(nil), base...), row.key)
	}
	return d, ""
}
