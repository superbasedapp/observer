package wire

// wireDef is one row of the wire table: a response protocol, recognized by
// the SHAPE of its first event or body (a wire capability), never by the
// provider that sent it. An OpenAI-compatible upstream of any kind that
// speaks the chat-completions wire is decoded by the chat row.
type wireDef struct {
	name string
	// sniff reports whether a first event (or, with body set, a whole JSON
	// body) has this wire's shape.
	sniff func(obj map[string]any, event string, body bool) bool
	// stream classifies one SSE event of this wire.
	stream func(st *streamState, ev Event, obj map[string]any) Event
	// body classifies a whole non-streamed body of this wire.
	body func(ev Event, obj map[string]any) Event
}

// The wire names.
const (
	WireOpenAIChat        = "openai_chat_completions"
	WireOpenAIResponses   = "openai_responses"
	WireAnthropicMessages = "anthropic_messages"
)

// wires is the wire table, walked top-down by sniffWire. The Anthropic and
// Responses rows match on a "type" they name; the chat row matches a
// "choices" array, so it comes last.
var wires = []*wireDef{
	{name: WireAnthropicMessages, sniff: anthropicSniff, stream: anthropicStream, body: anthropicBody},
	{name: WireOpenAIResponses, sniff: responsesSniff, stream: responsesStream, body: responsesBody},
	{name: WireOpenAIChat, sniff: chatSniff, stream: chatStream, body: chatBody},
}

// Wires returns the names of the wires the decoder reads, in table order.
func Wires() []string {
	out := make([]string, len(wires))
	for i, w := range wires {
		out[i] = w.name
	}
	return out
}

// sniffWire returns the first wire whose shape matches, or nil.
func sniffWire(obj map[string]any, event string, body bool) *wireDef {
	for _, w := range wires {
		if w.sniff(obj, event, body) {
			return w
		}
	}
	return nil
}

// content finishes a decoded event: content when it carries a delta or ends
// a part, framing otherwise.
func content(ev Event) Event {
	if len(ev.Deltas) > 0 || len(ev.DoneChoice) > 0 {
		ev.Class = ClassContent
	} else {
		ev.Class = ClassFraming
	}
	return ev
}
