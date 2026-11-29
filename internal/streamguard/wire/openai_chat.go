package wire

import "strconv"

// The OpenAI chat-completions wire (and every OpenAI-compatible upstream
// that speaks it: OpenRouter, Azure OpenAI, local servers). A stream is
// "data: {chunk}" events ending with "data: [DONE]"; a body is one
// chat.completion object.

var (
	// chatChunkKnown are a chunk's top-level keys. Only "choices" carries
	// content; the rest are metadata (OpenRouter's provider name, Azure's
	// filter verdict labels, OpenAI's obfuscation padding).
	chatChunkKnown = keySet("id", "object", "created", "model", "system_fingerprint",
		"service_tier", "obfuscation", "usage", "choices", "provider",
		"prompt_filter_results")
	// chatChoiceKnown are a streamed choice's keys. logprobs is NOT known:
	// a non-null logprobs carries token text the decoder does not model.
	chatChoiceKnown = keySet("index", "delta", "finish_reason", "native_finish_reason",
		"content_filter_results", "content_filter_offsets")
	// chatBodyChoiceKnown are a non-streamed choice's keys.
	chatBodyChoiceKnown = keySet("index", "message", "finish_reason", "native_finish_reason",
		"content_filter_results")
	// chatMessageKnown are the keys of a streamed delta or a body message.
	// annotations, audio and function_call are not known: when they carry
	// text the event is undecoded.
	chatMessageKnown = keySet("role", "content", "refusal", "reasoning_content", "reasoning", "tool_calls")
	chatToolKnown    = keySet("index", "id", "type", "function")
	chatFuncKnown    = keySet("name", "arguments")
)

// chatTextFields maps a message's text keys to their part types, in the
// order they are decoded.
var chatTextFields = []struct {
	key string
	typ PartType
}{
	{"content", PartText},
	{"refusal", PartRefusal},
	{"reasoning_content", PartReasoning},
	{"reasoning", PartReasoning},
}

func chatSniff(obj map[string]any, _ string, body bool) bool {
	if _, ok := array(obj, "choices"); !ok {
		return false
	}
	o, _ := str(obj, "object")
	if body {
		return o == "" || o == "chat.completion"
	}
	return o == "" || o == "chat.completion.chunk"
}

func chatStream(st *streamState, ev Event, obj map[string]any) Event {
	if k := unmodelled(obj, chatChunkKnown); k != "" {
		return undecoded(ev, "unmodelled chunk field "+k)
	}
	choices, _ := array(obj, "choices")
	for ci, c := range choices {
		cm, ok := c.(map[string]any)
		if !ok {
			return undecoded(ev, "choice is not an object")
		}
		if k := unmodelled(cm, chatChoiceKnown); k != "" {
			return undecoded(ev, "unmodelled choice field "+k)
		}
		idx, ok := num(cm, "index")
		if !ok {
			idx = ci
		}
		if d, ok := object(cm, "delta"); ok {
			deltas, why := chatMessage(d, idx, false, path("choices", ci, "delta"), st.chatToolSeq(idx).index)
			if why != "" {
				return undecoded(ev, why)
			}
			ev.Deltas = append(ev.Deltas, deltas...)
		} else if !isNull(cm, "delta") {
			return undecoded(ev, "delta is not an object")
		}
		if !isNull(cm, "finish_reason") {
			ev.DoneChoice = append(ev.DoneChoice, idx)
		}
	}
	return content(ev)
}

func chatBody(ev Event, obj map[string]any) Event {
	if k := unmodelled(obj, chatChunkKnown); k != "" {
		return undecoded(ev, "unmodelled body field "+k)
	}
	choices, _ := array(obj, "choices")
	for ci, c := range choices {
		cm, ok := c.(map[string]any)
		if !ok {
			return undecoded(ev, "choice is not an object")
		}
		if k := unmodelled(cm, chatBodyChoiceKnown); k != "" {
			return undecoded(ev, "unmodelled choice field "+k)
		}
		idx, ok := num(cm, "index")
		if !ok {
			idx = ci
		}
		m, ok := object(cm, "message")
		if !ok {
			if isNull(cm, "message") {
				continue
			}
			return undecoded(ev, "message is not an object")
		}
		deltas, why := chatMessage(m, idx, true, path("choices", ci, "message"), bodyToolIndex)
		if why != "" {
			return undecoded(ev, why)
		}
		ev.Deltas = append(ev.Deltas, deltas...)
	}
	ev.DoneAll = true
	ev.Class = ClassContent
	return ev
}

// chatToolIndexer returns the part index of the tool call at position ti of
// a message's tool_calls array.
type chatToolIndexer func(ti int, call map[string]any, name string) int

// bodyToolIndex indexes a non-streamed message's tool calls: every call is
// in the one array, so its position (or its own "index") names it.
func bodyToolIndex(ti int, call map[string]any, _ string) int {
	if i, ok := num(call, "index"); ok {
		return i
	}
	return ti
}

// chatToolSeq assigns part indexes to one streamed choice's tool calls. A
// call that carries "index" (the OpenAI wire) is that part. Some
// OpenAI-compatible servers omit it; each delta's array then holds one call
// at position 0, and a position would merge every call into part 0 (review
// W1R-32), which hands the checker one call's name over two calls' joined
// arguments. Such a call is told apart by its "id" (a new id is a new call)
// and, with no id, by a name (a fragment that names a function after the
// current call was named starts a new call); a bare fragment continues the
// current call.
type chatToolSeq struct {
	byID         map[string]int
	current      int // -1: no index-less call yet
	currentNamed bool
	next         int // the lowest index no call has used
}

// index implements chatToolIndexer for a streamed choice.
func (s *chatToolSeq) index(_ int, call map[string]any, name string) int {
	if i, ok := num(call, "index"); ok {
		s.next = max(s.next, i+1)
		return i
	}
	id, _ := str(call, "id")
	switch {
	case id != "":
		if i, ok := s.byID[id]; ok {
			s.current = i
			s.currentNamed = s.currentNamed || name != ""
			return i
		}
	case s.current >= 0 && (name == "" || !s.currentNamed):
		s.currentNamed = s.currentNamed || name != ""
		return s.current
	}
	i := s.next
	s.next++
	if id != "" {
		s.byID[id] = i
	}
	s.current, s.currentNamed = i, name != ""
	return i
}

// chatMessage decodes a streamed delta or a body message. In a body every
// delta is a snapshot and done. toolIndex names each tool call's part.
func chatMessage(m map[string]any, choice int, snapshot bool, base []any, toolIndex chatToolIndexer) ([]Delta, string) {
	if k := unmodelled(m, chatMessageKnown); k != "" {
		return nil, "unmodelled message field " + k
	}
	var out []Delta
	for _, f := range chatTextFields {
		v, present := m[f.key]
		if !present || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return nil, "message field " + f.key + " is not a string"
		}
		if s == "" && !snapshot {
			continue
		}
		out = append(out, Delta{
			Ref:      PartRef{Choice: choice, Index: 0, Type: f.typ},
			Text:     s,
			Snapshot: snapshot,
			Done:     snapshot,
			Path:     append(append([]any(nil), base...), f.key),
		})
	}
	if v, present := m["tool_calls"]; present && v != nil {
		tools, ok := v.([]any)
		if !ok {
			return nil, "tool_calls is not an array"
		}
		for ti, t := range tools {
			tm, ok := t.(map[string]any)
			if !ok {
				return nil, "tool call is not an object"
			}
			if k := unmodelled(tm, chatToolKnown); k != "" {
				return nil, "unmodelled tool call field " + k
			}
			fn, hasFn := object(tm, "function")
			if !hasFn && !isNull(tm, "function") {
				return nil, "tool call function is not an object"
			}
			if hasFn {
				if k := unmodelled(fn, chatFuncKnown); k != "" {
					return nil, "unmodelled function field " + k
				}
			}
			name, _ := str(fn, "name")
			d := Delta{Ref: PartRef{Choice: choice, Index: toolIndex(ti, tm, name), Type: PartToolCall}, Snapshot: snapshot, Done: snapshot}
			if hasFn {
				d.Name = name
				if args, ok := str(fn, "arguments"); ok {
					d.Text = args
					d.Path = append(append([]any(nil), base...), "tool_calls", ti, "function", "arguments")
				} else if !isNull(fn, "arguments") {
					return nil, "tool call " + strconv.Itoa(ti) + " arguments is not a string"
				}
			}
			out = append(out, d)
		}
	}
	return out, ""
}
