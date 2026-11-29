package wire

import "bytes"

// RealtimeEventsContentType is the gateway-internal content type of a
// realtime session's guard stream (lane W3-REALTIME): the session hands each
// upstream event to the S-2 guard compacted to one line, and FormatFor maps
// this type to FormatRealtime. It never appears on the wire, and it does not
// end in "+json", so no provider body is ever read as realtime events.
const RealtimeEventsContentType = "application/x-superbased-realtime-events"

// WireOpenAIRealtime is the realtime wire: the OpenAI Realtime API's server
// events (and any OpenAI-compatible realtime upstream speaking them). It is
// named by FormatRealtime, never sniffed from an SSE or JSON body, so it is
// not a row of the wire table.
const WireOpenAIRealtime = "openai_realtime"

// RealtimePreflightEvent is the synthetic control line a session writes to a
// fresh guard stream when it opens (lane W3-REALTIME, guard preflight): a
// session.updated event with no payload, so no check runs. A guard that
// decodes realtime classifies it as framing (GuardVerdict.Undecoded stays
// 0); a guard that cannot decode realtime (an unknown content type, an
// encoded body, a decoder without the realtime wire) counts it undecoded,
// and the session refuses 403 realtime_guard_unavailable rather than pass
// output through unguarded. The stream is then closed with a cancelled
// context, so the line is never released to anyone.
const RealtimePreflightEvent = "{\"type\":\"session.updated\"}\n"

// The realtime wire (FormatRealtime). One S-2 guard stream covers ONE
// response of a session, so a part is keyed by the response's output index
// (PartRef.Choice) and content index (PartRef.Index): the response is
// implicit. The session writes each upstream event compacted to one line
// ending in "\n" (a JSON string never holds a raw newline, so a line is one
// event); a released line is the event's exact upstream bytes, newline
// included, or, when a part it carries was redacted, the event re-encoded on
// one line (Reencode). Both event spellings are rows: the beta
// (2024-10-01 / 2024-12-17) names and the GA (gpt-realtime, 2025-08-28)
// renames, as published in OpenAI's Realtime API server-event reference.
//
//	| Events                                           | Decoded as                                                     |
//	|--------------------------------------------------|----------------------------------------------------------------|
//	| response.text.delta / .done                      | text part (output_index, content_index): delta, then snapshot  |
//	| response.output_text.delta / .done (GA)          | that completes it; redactable (the event's "delta" / "text")   |
//	| response.audio_transcript.delta / .done          | transcript part (PartTranscript), the same way; NOT redactable |
//	| response.output_audio_transcript.delta / .done   | (its audio cannot be redacted, so a redaction aborts)          |
//	| response.audio.delta / .done                     | an EMPTY delta on the transcript part of the same output and   |
//	| response.output_audio.delta / .done (GA)         | content index: no text, never checked, held and released under |
//	|                                                  | the transcript part's verdict (see below)                      |
//	| response.function_call_arguments.delta / .done   | tool-call part (output_index, 0), the done event its snapshot  |
//	| response.output_item.added / .done               | the item's parts opened / restated whole (snapshots)           |
//	| response.content_part.added / .done              | the part opened / restated whole                               |
//	| conversation.item.done / .retrieved              | an output item of this response: its parts as snapshots        |
//	| conversation.item.created / .added               | an output item of this response: undecoded when it carries     |
//	|                                                  | text, else framing. For both rows: the client's own input      |
//	|                                                  | echoed (a user or system message of input parts, a             |
//	|                                                  | function_call_output) or an item with no text: framing; any    |
//	|                                                  | other item with text: undecoded                                |
//	| response.created                                 | framing (an empty output)                                      |
//	| response.done                                    | every part restated whole (snapshots), and DoneAll             |
//	| session.*, transcription_session.*,              | framing: session control, usage and rate limits (an echoed     |
//	| conversation.created, rate_limits.updated,       | session configuration is released unchecked, as the Responses  |
//	| input_audio_buffer.*, output_audio_buffer.*,     | wire's echoed instructions are); the client's own input        |
//	| conversation.item.truncated / .deleted,          | transcription is the client's own speech echoed                |
//	| conversation.item.input_audio_transcription.*    |                                                                |
//	| (but .failed)                                    |                                                                |
//	| error, ...input_audio_transcription.failed       | undecoded (the error's message is checked as undecoded text)   |
//	| anything else; a line that is not a JSON object; | undecoded                                                      |
//	| an event without a type; an event of another     |                                                                |
//	| response; a known event with an unmodelled field |                                                                |
//	| that carries text                                |                                                                |
//	| a blank line                                     | framing                                                        |
//
// Restatements. The .done events, content_part.done, output_item.done, the
// done item echoes and response.done restate text the deltas already
// carried. Each is a SNAPSHOT of the same part only when it restates exactly
// the text that part's events carried so far (realtimeState.accept); a
// restatement that differs is undecoded (and response.done then does not
// end the parts). A holding guard thus never releases a restatement past a
// verdict that blocked its part's deltas (the restatement waits with, and is
// dropped with, the part), and never lets a differing restatement replace
// the part's text unchecked: the engine would check only the new text and
// release the earlier events under it. An undecoded restatement's own text
// is checked when it reaches the queue head, and the part keeps the text
// its events carried, checked whole when it completes (at the latest when
// the stream ends). The session reads usage from the upstream events, never
// from released ones, so holding response.done never changes metering.
//
// Audio is released under its transcript's verdict. The guard engine keys
// its parts by PartRef (output index, content index and type), so an audio
// delta is decoded as an empty-text delta on its transcript's PartRef: the
// engine holds the audio event until that part allows it, never asks a
// checker about audio, and drops it when the stream aborts. Per hold-back
// mode: part_complete and buffer_all release an audio event only once its
// transcript part is complete and its whole text passed (or never, after an
// abort); hold_chars releases it at its place in the transcript, once the
// transcript text received before it is N characters behind the checked
// text, like a transcript delta at that place; audio that arrives before
// any of its transcript waits for the transcript's first check (the engine
// applies the window only once the part has text or a check, W3 merge
// MP-RT-2); pass releases everything as it comes. A redaction of a
// transcript aborts the response (its audio cannot be redacted to match).
//
// Residuals: the client's own input echoed back (its text items, its
// audio's transcription) and an echoed session configuration are framing,
// released unchecked.

// realtimeWire is the realtime wire's identity: Decoder.Wire reports it. It
// has no sniff, stream or body function: FormatRealtime decodes lines with
// decodeRealtime.
var realtimeWire = &wireDef{name: WireOpenAIRealtime}

// realtimeState is what a realtime decoder remembers across events: the
// response its stream covers (the first response id seen), the output
// index of each output item id, so a conversation.item event restating one
// of this response's items is decoded onto its parts, and each part's text
// as its events have carried it, so a restatement is decoded as a snapshot
// only when it restates exactly that text (accept).
type realtimeState struct {
	response string
	items    map[string]int
	texts    map[PartRef]string
}

func newRealtimeState() *realtimeState {
	return &realtimeState{items: map[string]int{}, texts: map[PartRef]string{}}
}

// accept records an event's deltas against each part's text and reports
// whether every snapshot among them restates its part's text exactly (or
// the part has no text yet). A restatement that differs is never decoded as
// a snapshot: the guard engine would replace the part's text with it and
// check only the new text, releasing the part's earlier events (which carry
// the old text) under that check. The caller makes such an event undecoded
// instead, so its own text is checked and the part keeps the text its
// events carried, which is checked whole when the part completes (at the
// latest when the stream ends).
func (st *realtimeState) accept(ds []Delta) bool {
	for _, d := range ds {
		if cur := st.texts[d.Ref]; d.Snapshot && cur != "" && cur != d.Text {
			return false
		}
	}
	for _, d := range ds {
		if d.Snapshot {
			st.texts[d.Ref] = d.Text
		} else {
			st.texts[d.Ref] += d.Text
		}
	}
	return true
}

// decoded finishes an event that carries deltas: content (or framing, with
// none) when accept takes them, undecoded when a restatement differs.
func (st *realtimeState) decoded(ev Event, ds []Delta) Event {
	if !st.accept(ds) {
		return undecoded(ev, "a restatement that differs from the text its part's events carried")
	}
	ev.Deltas = ds
	return content(ev)
}

// sameResponse reports whether id is the stream's response, adopting the
// first id seen.
func (st *realtimeState) sameResponse(id string) bool {
	if st.response == "" {
		st.response = id
		return true
	}
	return st.response == id
}

// lineFramer splits a byte stream into newline-terminated lines, each kept
// with its "\n".
type lineFramer struct {
	buf  []byte // bytes of the line being read, not yet terminated
	from int    // where the next scan for "\n" resumes
}

// feed appends chunk and returns every line it completes.
func (f *lineFramer) feed(chunk []byte) [][]byte {
	f.buf = append(f.buf, chunk...)
	var out [][]byte
	start := 0
	for {
		i := bytes.IndexByte(f.buf[f.from:], '\n')
		if i < 0 {
			break
		}
		end := f.from + i + 1
		out = append(out, append([]byte(nil), f.buf[start:end]...))
		start, f.from = end, end
	}
	n := copy(f.buf, f.buf[start:])
	f.buf = f.buf[:n]
	f.from = n
	return out
}

// finish returns the unterminated tail as one last line, if any bytes
// remain: an upstream that ends without the newline still has its bytes
// decoded (or counted undecoded), never lost.
func (f *lineFramer) finish() [][]byte {
	if len(f.buf) == 0 {
		return nil
	}
	tail := append([]byte(nil), f.buf...)
	f.buf, f.from = nil, 0
	return [][]byte{tail}
}

// pending reports how many bytes are buffered in an unterminated line.
func (f *lineFramer) pending() int { return len(f.buf) }

// decodeLines classifies each framed line.
func (d *Decoder) decodeLines(lines [][]byte) []Event {
	if len(lines) == 0 {
		return nil
	}
	out := make([]Event, 0, len(lines))
	for _, l := range lines {
		out = append(out, d.decodeRealtime(l))
	}
	return out
}

// decodeRealtime classifies one realtime line.
func (d *Decoder) decodeRealtime(raw []byte) Event {
	ev := Event{Raw: raw, Realtime: true}
	data := bytes.TrimSpace(trimBOM(raw))
	if len(data) == 0 {
		// A blank line carries nothing.
		ev.Class = ClassFraming
		return ev
	}
	ev.Data = data
	obj, ok := parseObject(data)
	if !ok {
		return undecoded(ev, "line is not a JSON object")
	}
	t, _ := str(obj, "type")
	if t == "" {
		return undecoded(ev, "event without a type")
	}
	if rid, ok := str(obj, "response_id"); ok && rid != "" && !d.rt.sameResponse(rid) {
		return undecoded(ev, "event of another response")
	}
	decode, ok := realtimeEvents[t]
	if !ok {
		return undecoded(ev, "event type "+t)
	}
	return decode(d.rt, ev, obj)
}

// rtDecode decodes one realtime event of a known type.
type rtDecode func(st *realtimeState, ev Event, obj map[string]any) Event

// rtRow is one row of the realtime event table: the event's type names (the
// beta and GA spellings of one event) and how it is decoded.
type rtRow struct {
	types  []string
	decode rtDecode
}

// realtimeRows is the realtime server-event table (the table in the comment
// above, one row per event family). An event type not in it is undecoded.
var realtimeRows = []rtRow{
	{[]string{"response.text.delta", "response.output_text.delta"}, rtPartDelta(PartText, "delta", false, true)},
	{[]string{"response.text.done", "response.output_text.done"}, rtPartDelta(PartText, "text", true, true)},
	{[]string{"response.audio_transcript.delta", "response.output_audio_transcript.delta"}, rtPartDelta(PartTranscript, "delta", false, false)},
	{[]string{"response.audio_transcript.done", "response.output_audio_transcript.done"}, rtPartDelta(PartTranscript, "transcript", true, false)},
	{[]string{"response.audio.delta", "response.output_audio.delta"}, rtAudio("delta")},
	{[]string{"response.audio.done", "response.output_audio.done"}, rtAudio("")},
	{[]string{"response.function_call_arguments.delta"}, rtToolDelta("delta", false)},
	{[]string{"response.function_call_arguments.done"}, rtToolDelta("arguments", true)},
	{[]string{"response.output_item.added"}, rtOutputItem(false)},
	{[]string{"response.output_item.done"}, rtOutputItem(true)},
	{[]string{"response.content_part.added"}, rtContentPart(false)},
	{[]string{"response.content_part.done"}, rtContentPart(true)},
	{[]string{"conversation.item.created", "conversation.item.added"}, rtConversationItem(false)},
	{[]string{"conversation.item.done", "conversation.item.retrieved"}, rtConversationItem(true)},
	{[]string{"response.created"}, rtResponse(false)},
	{[]string{"response.done"}, rtResponse(true)},
	{[]string{"session.created", "session.updated", "transcription_session.created", "transcription_session.updated"}, rtFraming("session")},
	{[]string{"conversation.created"}, rtFraming("conversation")},
	{[]string{"rate_limits.updated"}, rtFraming("rate_limits")},
	{[]string{
		"input_audio_buffer.committed", "input_audio_buffer.cleared", "input_audio_buffer.speech_started",
		"input_audio_buffer.speech_stopped", "input_audio_buffer.timeout_triggered",
	}, rtFraming("audio_start_ms", "audio_end_ms")},
	{[]string{"output_audio_buffer.started", "output_audio_buffer.stopped", "output_audio_buffer.cleared"}, rtFraming()},
	{[]string{"conversation.item.truncated", "conversation.item.deleted"}, rtFraming("audio_end_ms")},
	{[]string{
		"conversation.item.input_audio_transcription.completed", "conversation.item.input_audio_transcription.delta",
		"conversation.item.input_audio_transcription.segment",
	}, rtFraming("transcript", "delta", "text", "logprobs", "usage", "id", "speaker", "start", "end")},
	{[]string{"error", "conversation.item.input_audio_transcription.failed"}, rtUndecoded("an error event's message")},
}

// realtimeEvents indexes realtimeRows by event type.
var realtimeEvents = func() map[string]rtDecode {
	m := map[string]rtDecode{}
	for _, r := range realtimeRows {
		for _, t := range r.types {
			m[t] = r.decode
		}
	}
	return m
}()

// rtEventKnown are the keys every realtime server event may carry beside its
// own payload: ids, indexes and the type.
var rtEventKnown = []string{
	"type", "event_id", "response_id", "item_id", "output_index", "content_index", "previous_item_id",
}

func rtKnown(extra ...string) map[string]bool {
	return keySet(append(append([]string(nil), rtEventKnown...), extra...)...)
}

var (
	// rtResponseKnown are a realtime response object's keys. Only "output"
	// is model output; status_details is checked on its own; the rest are
	// ids, usage (numbers) or an echo of the session's configuration.
	rtResponseKnown = keySet("id", "object", "status", "status_details", "output", "usage",
		"conversation_id", "output_modalities", "modalities", "max_output_tokens", "audio",
		"metadata", "voice", "output_audio_format", "temperature")
	rtStatusKnown     = keySet("type", "reason", "error")
	rtStatusErrKnown  = keySet("type", "code")
	rtMessageKnown    = keySet("id", "object", "type", "status", "role", "content")
	rtFuncCallKnown   = keySet("id", "object", "type", "status", "name", "call_id", "arguments")
	rtFuncOutputKnown = keySet("id", "object", "type", "status", "call_id", "output")
	rtPartKnown       = keySet("type", "text", "transcript", "audio", "format")
	rtInputPartKnown  = keySet("type", "text", "transcript", "audio", "format", "id")
)

// rtPartTypes maps an output content part type (both spellings) to its part
// type, the key that holds its text, and whether a redaction may rewrite it.
var rtPartTypes = map[string]struct {
	typ       PartType
	key       string
	patchable bool
}{
	"text":         {PartText, "text", true},
	"output_text":  {PartText, "text", true},
	"audio":        {PartTranscript, "transcript", false},
	"output_audio": {PartTranscript, "transcript", false},
}

// rtInputPartTypes are the content part types of the client's own input.
var rtInputPartTypes = keySet("input_text", "input_audio", "item_reference")

// rtPartDelta decodes a text or transcript ".delta" / ".done" event: a delta
// (or, done, a snapshot that completes the part) of the part at
// (output_index, content_index). patchable sets the text's path, so a
// redaction can rewrite it (never for a transcript: its audio could not be
// redacted to match).
func rtPartDelta(typ PartType, textKey string, done, patchable bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown(textKey)); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		ref, why := rtPartRef(obj, typ)
		if why != "" {
			return undecoded(ev, why)
		}
		text, ok := str(obj, textKey)
		if !ok {
			return undecoded(ev, textKey+" is not a string")
		}
		st.noteItem(obj, ref.Choice)
		d := Delta{Ref: ref, Text: text, Snapshot: done, Done: done}
		if patchable {
			d.Path = path(textKey)
		}
		return st.decoded(ev, []Delta{d})
	}
}

// rtAudio decodes an audio ".delta" (dataKey "delta", base64 audio) or
// ".done" event: an empty delta on the transcript part of the same output
// and content index, so the guard releases the audio only under that part's
// verdict and never checks the audio.
func rtAudio(dataKey string) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		known := rtKnown()
		if dataKey != "" {
			known[dataKey] = true
		}
		if k := unmodelled(obj, known); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		ref, why := rtPartRef(obj, PartTranscript)
		if why != "" {
			return undecoded(ev, why)
		}
		if dataKey != "" {
			if _, ok := str(obj, dataKey); !ok {
				return undecoded(ev, dataKey+" is not a string")
			}
		}
		st.noteItem(obj, ref.Choice)
		ev.Deltas = []Delta{{Ref: ref}}
		return content(ev)
	}
}

// rtToolDelta decodes a function call's arguments ".delta" or ".done" event:
// one tool-call part per output item, as on the Responses wire.
func rtToolDelta(textKey string, done bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown(textKey, "call_id", "name")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		oi, ok := num(obj, "output_index")
		if !ok {
			return undecoded(ev, "event without output_index")
		}
		text, ok := str(obj, textKey)
		if !ok {
			return undecoded(ev, textKey+" is not a string")
		}
		st.noteItem(obj, oi)
		d := Delta{
			Ref: PartRef{Choice: oi, Type: PartToolCall}, Text: text,
			Snapshot: done, Done: done, Path: path(textKey),
		}
		d.Name, _ = str(obj, "name")
		return st.decoded(ev, []Delta{d})
	}
}

// rtOutputItem decodes response.output_item.added (the item's parts opened)
// or .done (restated whole).
func rtOutputItem(done bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown("item")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		oi, ok := num(obj, "output_index")
		if !ok {
			return undecoded(ev, "event without output_index")
		}
		item, ok := object(obj, "item")
		if !ok {
			return undecoded(ev, "item is not an object")
		}
		deltas, why := st.item(item, oi, done, path("item"))
		if why != "" {
			return undecoded(ev, why)
		}
		return st.decoded(ev, deltas)
	}
}

// rtContentPart decodes response.content_part.added (the part opened) or
// .done (restated whole).
func rtContentPart(done bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown("part")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		oi, ok := num(obj, "output_index")
		if !ok {
			return undecoded(ev, "event without output_index")
		}
		ci, ok := num(obj, "content_index")
		if !ok {
			return undecoded(ev, "event without content_index")
		}
		pm, ok := object(obj, "part")
		if !ok {
			return undecoded(ev, "part is not an object")
		}
		d, why := rtPart(pm, oi, ci, done, path("part"))
		if why != "" {
			return undecoded(ev, why)
		}
		st.noteItem(obj, oi)
		return st.decoded(ev, []Delta{d})
	}
}

// rtConversationItem decodes a conversation.item event. A done echo
// (conversation.item.done, .retrieved) of an item this response output is
// decoded onto its parts as snapshots; an open echo of one (.created,
// .added) carrying text is undecoded (its text would otherwise be counted
// into the part twice, or replaced unchecked by a later snapshot); the
// client's own input echoed, or an item with no text, is framing; any other
// item with text (an earlier response's output, retrieved) is undecoded, so
// its text is checked and never released unchecked.
func rtConversationItem(done bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown("item")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		item, ok := object(obj, "item")
		if !ok {
			return undecoded(ev, "item is not an object")
		}
		if id, _ := str(item, "id"); id != "" {
			if oi, ok := st.items[id]; ok {
				if !done && rtItemText(item) {
					return undecoded(ev, "an open echo of this response's item carrying text")
				}
				deltas, why := st.item(item, oi, done, path("item"))
				if why != "" {
					return undecoded(ev, why)
				}
				return st.decoded(ev, deltas)
			}
		}
		switch {
		case rtInputEcho(item):
			ev.Class = ClassFraming
			return ev
		case !rtItemText(item):
			ev.Class = ClassFraming
			return ev
		}
		return undecoded(ev, "item with text that is not this response's output")
	}
}

// rtResponse decodes response.created (framing: its output is empty) or
// response.done (every part restated whole, and the end of the response).
func rtResponse(done bool) rtDecode {
	return func(st *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, rtKnown("response")); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		r, ok := object(obj, "response")
		if !ok {
			return undecoded(ev, "response is not an object")
		}
		if id, _ := str(r, "id"); id != "" && !st.sameResponse(id) {
			return undecoded(ev, "event of another response")
		}
		if k := unmodelled(r, rtResponseKnown); k != "" {
			return undecoded(ev, "unmodelled response field "+k)
		}
		if why := rtStatusDetails(r); why != "" {
			return undecoded(ev, why)
		}
		if !done {
			if carriesText(r["output"]) {
				return undecoded(ev, "response output before completion")
			}
			ev.Class = ClassFraming
			return ev
		}
		items, _ := array(r, "output")
		var deltas []Delta
		for i, it := range items {
			im, ok := it.(map[string]any)
			if !ok {
				return undecoded(ev, "output item is not an object")
			}
			ds, why := st.item(im, i, true, path("response", "output", i))
			if why != "" {
				return undecoded(ev, why)
			}
			deltas = append(deltas, ds...)
		}
		if !st.accept(deltas) {
			// Not DoneAll: the parts complete with the text their events
			// carried, at the latest when the stream ends.
			return undecoded(ev, "a restatement that differs from the text its part's events carried")
		}
		ev.Deltas = deltas
		ev.DoneAll = true
		ev.Class = ClassContent
		return ev
	}
}

// rtFraming decodes a control, session, usage or rate-limit event: framing
// when it carries no text beyond its known keys.
func rtFraming(extra ...string) rtDecode {
	known := rtKnown(extra...)
	return func(_ *realtimeState, ev Event, obj map[string]any) Event {
		if k := unmodelled(obj, known); k != "" {
			return undecoded(ev, "unmodelled field "+k)
		}
		ev.Class = ClassFraming
		return ev
	}
}

// rtUndecoded decodes a known event whose text the guard checks as
// undecoded text (an error's message).
func rtUndecoded(why string) rtDecode {
	return func(_ *realtimeState, ev Event, _ map[string]any) Event {
		return undecoded(ev, why)
	}
}

// rtPartRef reads a part's (output_index, content_index).
func rtPartRef(obj map[string]any, typ PartType) (PartRef, string) {
	oi, ok := num(obj, "output_index")
	if !ok {
		return PartRef{}, "event without output_index"
	}
	ci, ok := num(obj, "content_index")
	if !ok {
		return PartRef{}, "event without content_index"
	}
	return PartRef{Choice: oi, Index: ci, Type: typ}, ""
}

// noteItem records the event's item id as the output item at oi.
func (st *realtimeState) noteItem(obj map[string]any, oi int) {
	if id, _ := str(obj, "item_id"); id != "" {
		st.items[id] = oi
	}
}

// rtStatusDetails checks a response's status_details: its type, reason and
// error type and code are vocabulary; any other text is unmodelled.
func rtStatusDetails(r map[string]any) string {
	if isNull(r, "status_details") {
		return ""
	}
	sd, ok := object(r, "status_details")
	if !ok {
		return "status_details is not an object"
	}
	if k := unmodelled(sd, rtStatusKnown); k != "" {
		return "unmodelled status_details field " + k
	}
	if isNull(sd, "error") {
		return ""
	}
	e, ok := object(sd, "error")
	if !ok {
		return "status_details error is not an object"
	}
	if k := unmodelled(e, rtStatusErrKnown); k != "" {
		return "unmodelled status_details error field " + k
	}
	return ""
}

// item decodes one output item at output index oi (and records its id): a
// message's content parts, or a function call's arguments. An added item
// opens its parts; a done item restates each whole.
func (st *realtimeState) item(item map[string]any, oi int, done bool, base []any) ([]Delta, string) {
	sub := func(elems ...any) []any { return append(append([]any(nil), base...), elems...) }
	if id, _ := str(item, "id"); id != "" {
		st.items[id] = oi
	}
	switch it, _ := str(item, "type"); it {
	case "message":
		if k := unmodelled(item, rtMessageKnown); k != "" {
			return nil, "unmodelled message field " + k
		}
		parts, _ := array(item, "content")
		var out []Delta
		for ci, p := range parts {
			pm, ok := p.(map[string]any)
			if !ok {
				return nil, "content part is not an object"
			}
			d, why := rtPart(pm, oi, ci, done, sub("content", ci))
			if why != "" {
				return nil, why
			}
			out = append(out, d)
		}
		return out, ""
	case "function_call":
		if k := unmodelled(item, rtFuncCallKnown); k != "" {
			return nil, "unmodelled function call field " + k
		}
		d := Delta{Ref: PartRef{Choice: oi, Type: PartToolCall}, Done: done}
		d.Name, _ = str(item, "name")
		if args, ok := str(item, "arguments"); ok {
			d.Text, d.Snapshot, d.Path = args, done, sub("arguments")
		}
		return []Delta{d}, ""
	default:
		return nil, "output item type " + it
	}
}

// rtPart decodes one output content part. An added part's text (often "")
// opens the part; a done part's text is a snapshot. A part that does not
// carry its text key is completed, never emptied.
func rtPart(pm map[string]any, oi, ci int, done bool, base []any) (Delta, string) {
	pt, _ := str(pm, "type")
	row, ok := rtPartTypes[pt]
	if !ok {
		return Delta{}, "content part type " + pt
	}
	if k := unmodelled(pm, rtPartKnown); k != "" {
		return Delta{}, "unmodelled content part field " + k
	}
	d := Delta{Ref: PartRef{Choice: oi, Index: ci, Type: row.typ}, Done: done}
	if s, ok := str(pm, row.key); ok {
		d.Text, d.Snapshot = s, done
		if row.patchable {
			d.Path = append(append([]any(nil), base...), row.key)
		}
	}
	return d, ""
}

// rtInputEcho reports whether a conversation item is the client's own input
// echoed back: a function call's output, or a user or system message whose
// parts are all input parts, with no field the decoder does not model.
func rtInputEcho(item map[string]any) bool {
	switch it, _ := str(item, "type"); it {
	case "function_call_output":
		return unmodelled(item, rtFuncOutputKnown) == ""
	case "message":
		if role, _ := str(item, "role"); role != "user" && role != "system" {
			return false
		}
		if unmodelled(item, rtMessageKnown) != "" {
			return false
		}
		parts, _ := array(item, "content")
		for _, p := range parts {
			pm, ok := p.(map[string]any)
			if !ok {
				return false
			}
			if pt, _ := str(pm, "type"); !rtInputPartTypes[pt] {
				return false
			}
			if unmodelled(pm, rtInputPartKnown) != "" {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// rtItemText reports whether a conversation item carries model text: a
// content part's text or transcript, a function call's arguments or output,
// or any field the decoder does not model that holds text.
func rtItemText(item map[string]any) bool {
	known := keySet("id", "object", "type", "status", "role", "content", "name", "call_id")
	if unmodelled(item, known) != "" {
		return true
	}
	parts, _ := array(item, "content")
	for _, p := range parts {
		pm, ok := p.(map[string]any)
		if !ok {
			return true
		}
		if unmodelled(pm, keySet("type", "audio", "format", "id")) != "" {
			return true
		}
	}
	return false
}
