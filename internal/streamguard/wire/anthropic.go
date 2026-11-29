package wire

import (
	"bytes"
	"encoding/json"
)

// The Anthropic messages wire. A stream is typed events (the SSE event name
// equals the data's "type"): message_start, content_block_start/delta/stop
// per content block, message_delta, message_stop, ping. A body is one
// "message" object with a content array.

var (
	anthEventKnown   = keySet("type", "index", "content_block", "delta", "message", "usage", "context_management")
	anthMessageKnown = keySet("id", "type", "role", "model", "content", "stop_reason", "stop_sequence",
		"stop_details", "usage", "container", "context_management")
	// anthMsgDeltaKnown are message_delta's delta keys. stop_sequence is
	// the request's own stop string echoed back.
	anthMsgDeltaKnown = keySet("stop_reason", "stop_sequence", "stop_details", "container")
	// anthBlockKnown are a content block's keys per block type. citations is
	// never known: a text block with citations is undecoded.
	anthBlockKnown = map[string]map[string]bool{
		"text":     keySet("type", "text"),
		"thinking": keySet("type", "thinking", "signature"),
		"tool_use": keySet("type", "id", "name", "input", "caller"),
	}
	// anthDeltaRows map a content_block_delta's delta type to the key that
	// holds its text and the part type; a nil row is framing (a thinking
	// block's signature).
	anthDeltaRows = map[string]*struct {
		key string
		typ PartType
	}{
		"text_delta":       {"text", PartText},
		"thinking_delta":   {"thinking", PartReasoning},
		"input_json_delta": {"partial_json", PartToolCall},
		"signature_delta":  nil,
	}
	// anthBlockTypes map a content block type to its part type.
	anthBlockTypes = map[string]PartType{
		"text":     PartText,
		"thinking": PartReasoning,
		"tool_use": PartToolCall,
	}
	// anthFramingEvents are the event types that carry no content.
	anthFramingEvents = keySet("message_start", "message_delta", "message_stop", "ping", "content_block_stop")
)

func anthropicSniff(obj map[string]any, event string, body bool) bool {
	t, _ := str(obj, "type")
	if body {
		return t == "message"
	}
	switch t {
	case "message_start", "content_block_start", "content_block_delta", "content_block_stop",
		"message_delta", "message_stop", "ping":
		return event == "" || event == t
	}
	return false
}

//nolint:gocyclo // one branch per Anthropic stream event and content-block type by design; complexity tracks the upstream wire format, not logic depth.
func anthropicStream(st *streamState, ev Event, obj map[string]any) Event {
	t, _ := str(obj, "type")
	if ev.Name != "" && ev.Name != t {
		return undecoded(ev, "event name and data type differ")
	}
	if k := unmodelled(obj, anthEventKnown); k != "" {
		return undecoded(ev, "unmodelled event field "+k)
	}
	switch t {
	case "message_start":
		m, ok := object(obj, "message")
		if !ok {
			return undecoded(ev, "message_start without a message")
		}
		if k := unmodelled(m, anthMessageKnown); k != "" {
			return undecoded(ev, "unmodelled message field "+k)
		}
		if carriesText(m["content"]) {
			return undecoded(ev, "message_start carries content")
		}
		ev.Class = ClassFraming
		return ev
	case "content_block_start":
		idx, ok := num(obj, "index")
		if !ok {
			return undecoded(ev, "content block without an index")
		}
		b, ok := object(obj, "content_block")
		if !ok {
			return undecoded(ev, "content_block is not an object")
		}
		bt, _ := str(b, "type")
		typ, ok := anthBlockTypes[bt]
		if !ok {
			delete(st.types, [2]int{0, idx})
			return undecoded(ev, "content block type "+bt)
		}
		if k := unmodelled(b, anthBlockKnown[bt]); k != "" {
			delete(st.types, [2]int{0, idx})
			return undecoded(ev, "unmodelled content block field "+k)
		}
		st.types[[2]int{0, idx}] = typ
		d := Delta{Ref: PartRef{Choice: 0, Index: idx, Type: typ}}
		switch typ {
		case PartText:
			d.Text, _ = str(b, "text")
			d.Path = path("content_block", "text")
		case PartReasoning:
			d.Text, _ = str(b, "thinking")
			d.Path = path("content_block", "thinking")
		case PartToolCall:
			d.Name, _ = str(b, "name")
			if carriesText(b["input"]) {
				// The input arrives as input_json_delta; a start that already
				// carries some is a shape the decoder does not model.
				return undecoded(ev, "tool_use start carries input")
			}
		}
		ev.Deltas = []Delta{d}
		return content(ev)
	case "content_block_delta":
		idx, ok := num(obj, "index")
		if !ok {
			return undecoded(ev, "content block delta without an index")
		}
		dm, ok := object(obj, "delta")
		if !ok {
			return undecoded(ev, "delta is not an object")
		}
		dt, _ := str(dm, "type")
		row, known := anthDeltaRows[dt]
		if !known {
			return undecoded(ev, "delta type "+dt)
		}
		if row == nil {
			if k := unmodelled(dm, keySet("type", "signature")); k != "" {
				return undecoded(ev, "unmodelled delta field "+k)
			}
			ev.Class = ClassFraming
			return ev
		}
		if k := unmodelled(dm, keySet("type", row.key)); k != "" {
			return undecoded(ev, "unmodelled delta field "+k)
		}
		if open, ok := st.types[[2]int{0, idx}]; !ok || open != row.typ {
			return undecoded(ev, "delta for a block the decoder did not open as "+string(row.typ))
		}
		text, ok := str(dm, row.key)
		if !ok {
			return undecoded(ev, "delta "+row.key+" is not a string")
		}
		ev.Deltas = []Delta{{Ref: PartRef{Choice: 0, Index: idx, Type: row.typ}, Text: text, Path: path("delta", row.key)}}
		return content(ev)
	case "content_block_stop":
		idx, ok := num(obj, "index")
		if !ok {
			return undecoded(ev, "content block stop without an index")
		}
		if typ, ok := st.types[[2]int{0, idx}]; ok {
			ev.Deltas = []Delta{{Ref: PartRef{Choice: 0, Index: idx, Type: typ}, Done: true}}
			return content(ev)
		}
		ev.Class = ClassFraming
		return ev
	case "message_delta":
		if dm, ok := object(obj, "delta"); ok {
			if k := unmodelled(dm, anthMsgDeltaKnown); k != "" {
				return undecoded(ev, "unmodelled message delta field "+k)
			}
		}
		ev.Class = ClassFraming
		return ev
	case "message_stop":
		ev.Class = ClassFraming
		ev.DoneAll = true
		return ev
	}
	if anthFramingEvents[t] {
		ev.Class = ClassFraming
		return ev
	}
	return undecoded(ev, "event type "+t)
}

func anthropicBody(ev Event, obj map[string]any) Event {
	if k := unmodelled(obj, anthMessageKnown); k != "" {
		return undecoded(ev, "unmodelled message field "+k)
	}
	blocks, _ := array(obj, "content")
	for i, b := range blocks {
		bm, ok := b.(map[string]any)
		if !ok {
			return undecoded(ev, "content block is not an object")
		}
		bt, _ := str(bm, "type")
		typ, ok := anthBlockTypes[bt]
		if !ok {
			return undecoded(ev, "content block type "+bt)
		}
		if k := unmodelled(bm, anthBlockKnown[bt]); k != "" {
			return undecoded(ev, "unmodelled content block field "+k)
		}
		d := Delta{Ref: PartRef{Choice: 0, Index: i, Type: typ}, Snapshot: true, Done: true}
		switch typ {
		case PartText:
			d.Text, _ = str(bm, "text")
			d.Path = path("content", i, "text")
		case PartReasoning:
			d.Text, _ = str(bm, "thinking")
			d.Path = path("content", i, "thinking")
		case PartToolCall:
			d.Name, _ = str(bm, "name")
			if in, present := bm["input"]; present {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(in); err != nil {
					return undecoded(ev, "tool_use input does not encode")
				}
				d.Text = string(bytes.TrimRight(buf.Bytes(), "\n"))
				d.Path = path("content", i, "input")
				d.ArgsObject = true
			}
		}
		ev.Deltas = append(ev.Deltas, d)
	}
	ev.DoneAll = true
	ev.Class = ClassContent
	return ev
}
