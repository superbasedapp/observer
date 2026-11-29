package wire

import (
	"bytes"
	"strings"
)

// Class is what an event is to a guard: content it decoded, framing it knows
// carries no content, or something it did not decode.
type Class int

// The three event classes.
const (
	// ClassFraming is an event the decoder knows carries no content: message
	// start and stop, ping, a usage-only event, the [DONE] sentinel, an SSE
	// comment.
	ClassFraming Class = iota
	// ClassContent is an event whose content the decoder decoded into Deltas.
	ClassContent
	// ClassUndecoded is everything else: an event type the decoder does not
	// know, data that is not JSON, or a known event carrying a field the
	// decoder does not model (citations, annotations, logprobs, audio).
	ClassUndecoded
)

// String names the class.
func (c Class) String() string {
	switch c {
	case ClassFraming:
		return "framing"
	case ClassContent:
		return "content"
	default:
		return "undecoded"
	}
}

// PartType is the kind of a content part.
type PartType string

// The decoded part types. PartUndecoded is never produced by a decoder; a
// guard uses it to name the text of an undecoded event when it checks it.
const (
	PartText      PartType = "text"
	PartRefusal   PartType = "refusal"
	PartReasoning PartType = "reasoning"
	PartToolCall  PartType = "tool_call"
	PartUndecoded PartType = "undecoded"
	// PartTranscript is the text transcript of a spoken (audio) part of a
	// realtime response (realtime.go). An audio delta carries no text: it is
	// decoded as an empty delta on its transcript's part, so a guard holds
	// and releases the audio under the transcript's verdict and never checks
	// the audio itself.
	PartTranscript PartType = "transcript"
)

// TextLike reports whether a part type carries prose (text, refusal,
// reasoning or a spoken part's transcript), as opposed to a tool call's name
// and arguments.
func (t PartType) TextLike() bool {
	return t == PartText || t == PartRefusal || t == PartReasoning || t == PartTranscript
}

// PartRef names one content part of a response. Choice is the OpenAI chat
// choice index or the Responses output index (0 on Anthropic); Index is the
// part within it (the Anthropic content block, the Responses content or
// summary index, the chat tool-call index; 0 for a chat choice's text).
type PartRef struct {
	Choice int
	Index  int
	Type   PartType
}

// Delta is one piece of a part decoded from one event.
type Delta struct {
	Ref PartRef
	// Text is the text appended to the part (a tool call's argument
	// fragment), or with Snapshot set, the part's whole text so far.
	Text string
	// Snapshot marks Text as a restatement of the part's whole text (a
	// Responses ".done" event, a non-streamed body), not an append.
	Snapshot bool
	// Name is a tool call's name when this event carries it.
	Name string
	// Path is the JSON path, inside the event's data, of the string that
	// holds Text; nil when this event holds no such string. A guard that
	// redacts the part rewrites the string at Path.
	Path []any
	// ArgsObject marks Path as a JSON object (an Anthropic tool_use input in
	// a non-streamed body), not a string.
	ArgsObject bool
	// Done marks the part complete at this event.
	Done bool
}

// Event is one decoded upstream event.
type Event struct {
	// Raw is the event's exact upstream bytes (for SSE, its terminating
	// blank line included; for a JSON body, the whole body).
	Raw []byte
	// Name is the SSE event field, if any.
	Name string
	// Data is the SSE data payload (the JSON body for a non-streamed body).
	Data []byte
	// Class is what the event is to a guard.
	Class Class
	// Deltas are the decoded content pieces of a content event.
	Deltas []Delta
	// DoneAll marks every part complete at this event (the end of the
	// response: message_stop, [DONE], response.completed, a JSON body).
	DoneAll bool
	// DoneChoice lists choices every part of which is complete at this event
	// (a chat finish_reason).
	DoneChoice []int
	// Why says, for an undecoded event, what was not decoded.
	Why string
	// JSONBody marks the event as a whole non-streamed JSON body, re-encoded
	// without SSE framing.
	JSONBody bool
	// Realtime marks the event as one line of a realtime session's events
	// (FormatRealtime), re-encoded as its compacted JSON and a newline.
	Realtime bool
}

// Format is the framing of a response body.
type Format int

// The response formats a decoder reads.
const (
	FormatUnknown Format = iota
	FormatSSE
	FormatJSON
	// FormatRealtime is a realtime session's events, one compacted JSON
	// event per line (lane W3-REALTIME, realtime.go). It is named only by
	// the gateway-internal RealtimeEventsContentType, never by a wire
	// Content-Type.
	FormatRealtime
)

// FormatFor maps a Content-Type to a format: text/event-stream is SSE, an
// application/json (or +json) type is a JSON body, and the gateway-internal
// RealtimeEventsContentType is a realtime session's events. Anything else is
// unknown.
func FormatFor(contentType string) Format {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case ct == RealtimeEventsContentType:
		return FormatRealtime
	case ct == "text/event-stream":
		return FormatSSE
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		return FormatJSON
	default:
		return FormatUnknown
	}
}

// SniffFormat guesses a body's format from its first bytes: a body that
// starts (after a byte order mark and whitespace) with '{' or '[' is JSON,
// anything else is SSE. ok is false while no non-space byte has been seen
// (a partial byte order mark included).
func SniffFormat(prefix []byte) (f Format, ok bool) {
	if len(prefix) < len(utf8BOM) && bytes.HasPrefix(utf8BOM, prefix) {
		return FormatUnknown, false
	}
	t := bytes.TrimLeft(trimBOM(prefix), " \t\r\n")
	if len(t) == 0 {
		return FormatUnknown, false
	}
	if t[0] == '{' || t[0] == '[' {
		return FormatJSON, true
	}
	return FormatSSE, true
}

// Decoder decodes one response. It holds state (the wire it recognized, the
// type of each open content block, the bytes of an unterminated event), so a
// response builds its own and never shares it.
type Decoder struct {
	format Format
	framer sseFramer
	lines  lineFramer // FormatRealtime's newline framing
	body   []byte     // a JSON body, accumulated until Finish
	wire   *wireDef
	state  *streamState
	rt     *realtimeState // FormatRealtime only
}

// NewDecoder returns a decoder for a body of the given format. The wire
// (chat completions, Responses, Anthropic messages) is recognized from the
// first event or body that matches one wire's shape (Wires). FormatRealtime
// names its wire itself (WireOpenAIRealtime): a realtime session's events,
// one compacted JSON event per line (realtime.go).
func NewDecoder(f Format) *Decoder {
	d := &Decoder{format: f, state: newStreamState()}
	if f == FormatRealtime {
		d.wire = realtimeWire
		d.rt = newRealtimeState()
	}
	return d
}

// Format is the decoder's format.
func (d *Decoder) Format() Format { return d.format }

// Wire is the name of the wire the decoder recognized, or "" before it
// recognized one.
func (d *Decoder) Wire() string {
	if d.wire == nil {
		return ""
	}
	return d.wire.name
}

// Pending is the number of bytes the decoder holds that no returned event
// covers yet.
func (d *Decoder) Pending() int {
	switch d.format {
	case FormatJSON:
		return len(d.body)
	case FormatRealtime:
		return d.lines.pending()
	default:
		return d.framer.pending()
	}
}

// Feed takes the next chunk and returns the events it completes, in upstream
// order. A JSON body completes only at Finish.
func (d *Decoder) Feed(chunk []byte) []Event {
	switch d.format {
	case FormatSSE:
		raws := d.framer.feed(chunk)
		out := make([]Event, 0, len(raws))
		for _, r := range raws {
			out = append(out, d.decodeSSE(r))
		}
		return out
	case FormatJSON:
		d.body = append(d.body, chunk...)
		return nil
	case FormatRealtime:
		return d.decodeLines(d.lines.feed(chunk))
	default:
		return nil
	}
}

// Finish ends the body and returns its last events: an SSE tail with no
// terminating blank line, a whole JSON body, or a realtime line with no
// terminating newline.
func (d *Decoder) Finish() []Event {
	switch d.format {
	case FormatSSE:
		raws := d.framer.finish()
		out := make([]Event, 0, len(raws))
		for _, r := range raws {
			out = append(out, d.decodeSSE(r))
		}
		return out
	case FormatJSON:
		if len(d.body) == 0 {
			return nil
		}
		body := d.body
		d.body = nil
		return []Event{d.decodeJSON(body)}
	case FormatRealtime:
		return d.decodeLines(d.lines.finish())
	default:
		return nil
	}
}

// decodeSSE classifies one framed SSE event.
func (d *Decoder) decodeSSE(r rawEvent) Event {
	ev := Event{Raw: r.raw, Name: r.name, Data: r.data}
	if !r.hasData {
		// A comment, a keep-alive, an id or retry line, or blank lines: no
		// payload, so no content. An event field with no data is framing too
		// (a client dispatches nothing for it).
		ev.Class = ClassFraming
		return ev
	}
	data := bytes.TrimSpace(r.data)
	if bytes.Equal(data, []byte("[DONE]")) {
		ev.Class = ClassFraming
		ev.DoneAll = true
		return ev
	}
	obj, ok := parseObject(data)
	if !ok {
		return undecoded(ev, "data is not a JSON object")
	}
	w := d.wire
	if w == nil {
		w = sniffWire(obj, r.name, false)
		if w == nil {
			return undecoded(ev, "no wire matches the event's shape")
		}
		d.wire = w
	}
	return d.state.restated(w.stream(d.state, ev, obj))
}

// decodeJSON classifies a whole non-streamed JSON body.
func (d *Decoder) decodeJSON(body []byte) Event {
	ev := Event{Raw: body, Data: body, JSONBody: true, DoneAll: true}
	obj, ok := parseObject(bytes.TrimSpace(trimBOM(body)))
	if !ok {
		return undecoded(ev, "body is not a JSON object")
	}
	w := d.wire
	if w == nil {
		w = sniffWire(obj, "", true)
		if w == nil {
			return undecoded(ev, "no wire matches the body's shape")
		}
		d.wire = w
	}
	return w.body(ev, obj)
}

// undecoded marks ev undecoded with a reason.
func undecoded(ev Event, why string) Event {
	ev.Class = ClassUndecoded
	ev.Deltas = nil
	ev.Why = why
	return ev
}

// streamState is what a decoder remembers across events: the type of each
// open part, keyed by (choice, index), for wires whose delta events do not
// restate it, the chat wire's tool-call numbering per choice, and each
// part's text as its events have carried it (restated).
type streamState struct {
	types     map[[2]int]PartType
	chatTools map[int]*chatToolSeq
	texts     map[PartRef]string
}

func newStreamState() *streamState {
	return &streamState{types: map[[2]int]PartType{}, chatTools: map[int]*chatToolSeq{}, texts: map[PartRef]string{}}
}

// restated applies the restatement rule to a decoded SSE event, on every SSE
// wire (OpenAI Responses, chat completions, Anthropic messages): a snapshot
// (a .done event, an output item or a completed response restating a part)
// is content only when it restates exactly the text that part's events
// carried so far, or the part has none yet. A snapshot that differs is
// undecoded: the guard engine would otherwise replace the part's text with
// it and check only the new text, then release the earlier events (which
// carry the old text) under that check, so a hostile upstream could pass
// text no check saw. Undecoded, its own text is checked, and the part keeps
// the text its events carried, checked whole when it completes. The
// realtime decoder applies the same rule (realtimeState.accept). W3 merge,
// MP-RT-3 (lead ruling on REALTIME Q4).
func (st *streamState) restated(ev Event) Event {
	if ev.Class != ClassContent {
		return ev
	}
	for _, d := range ev.Deltas {
		if cur := st.texts[d.Ref]; d.Snapshot && cur != "" && cur != d.Text {
			return undecoded(ev, "a restatement that differs from the text its part's events carried")
		}
	}
	for _, d := range ev.Deltas {
		if d.Snapshot {
			st.texts[d.Ref] = d.Text
		} else {
			st.texts[d.Ref] += d.Text
		}
	}
	return ev
}

// chatToolSeq returns the tool-call numbering of a chat choice.
func (st *streamState) chatToolSeq(choice int) *chatToolSeq {
	s, ok := st.chatTools[choice]
	if !ok {
		s = &chatToolSeq{byID: map[string]int{}, current: -1}
		st.chatTools[choice] = s
	}
	return s
}
