package streamend

import (
	"encoding/json"
	"strings"
)

// Wire names a streamed response wire by its error event. The first three
// spell the response guard's wire names (internal/streamguard/wire), so a
// relay that recognized a stream's wire maps it one to one.
type Wire string

// The wires with an error event.
const (
	// OpenAIChat is chat completions, and the legacy completions stream,
	// which the OpenAI SDKs read the same way: data-only events.
	OpenAIChat Wire = "openai_chat_completions"
	// OpenAIResponses is the Responses API's typed events.
	OpenAIResponses Wire = "openai_responses"
	// AnthropicMessages is the Anthropic Messages stream.
	AnthropicMessages Wire = "anthropic_messages"
	// GeminiGenerate is Gemini's streamGenerateContent (Google AI and
	// Vertex), data-only events.
	GeminiGenerate Wire = "gemini_generate_content"
)

// Error is the refusal an error event carries: the HTTP status the refusal
// would have had, the caller's error type word for it (OpenAI and Anthropic
// spell it; the relay owns its dialect's status table), the refusal's code
// and a fixed message. Never content.
type Error struct {
	Status        int
	Type          string
	Code, Message string
}

// eventRow is one wire's error event: the SSE event name ("" for a
// data-only event) and its data.
type eventRow struct {
	event string
	data  func(e Error) map[string]any
}

// events is the error event of each wire, one row per wire.
var events = map[Wire]eventRow{
	// A data-only chunk whose "error" object every OpenAI SDK raises on.
	OpenAIChat: {data: func(e Error) map[string]any {
		return map[string]any{"error": openAIErrorObject(e)}
	}},
	// The documented "error" event (type, code, message, param), with the
	// error object beside it, which the Python and Go SDKs need to raise it
	// (the Node SDK raises any "error" event).
	OpenAIResponses: {event: "error", data: func(e Error) map[string]any {
		return map[string]any{
			"type": "error", "code": e.Code, "message": e.Message, "param": nil,
			"error": openAIErrorObject(e),
		}
	}},
	// The documented "error" event; the code rides in details as in the
	// gateway's own Anthropic refusals.
	AnthropicMessages: {event: "error", data: func(e Error) map[string]any {
		return map[string]any{"type": "error", "error": map[string]any{
			"type": e.Type, "message": e.Message,
			"details": map[string]any{"error_code": e.Code},
		}}
	}},
	// Gemini's error object (code, message, status) as its stream sends it,
	// the code beside it as the gateway's Gemini refusals carry it.
	GeminiGenerate: {data: func(e Error) map[string]any {
		return map[string]any{
			"error":  map[string]any{"code": e.Status, "message": e.Message, "status": geminiStatus(e.Status)},
			"reason": e.Code,
		}
	}},
}

// openAIErrorObject is the OpenAI dialect's error object.
func openAIErrorObject(e Error) map[string]any {
	return map[string]any{"message": e.Message, "type": e.Type, "param": nil, "code": e.Code}
}

// geminiStatuses maps an HTTP status to Gemini's status word; any other is
// geminiStatusDefault4xx or geminiStatusDefault5xx.
var geminiStatuses = map[int]string{
	400: "INVALID_ARGUMENT", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED",
	404: "NOT_FOUND", 409: "ABORTED", 422: "INVALID_ARGUMENT", 429: "RESOURCE_EXHAUSTED",
	500: "INTERNAL", 503: "UNAVAILABLE", 504: "DEADLINE_EXCEEDED",
}

const (
	geminiStatusDefault4xx = "FAILED_PRECONDITION"
	geminiStatusDefault5xx = "INTERNAL"
)

func geminiStatus(status int) string {
	if s, ok := geminiStatuses[status]; ok {
		return s
	}
	if status >= 500 {
		return geminiStatusDefault5xx
	}
	return geminiStatusDefault4xx
}

// Event returns wire w's error event for e as SSE bytes (a complete event,
// its blank line included), and false for a wire with no row.
func Event(w Wire, e Error) ([]byte, bool) {
	row, ok := events[w]
	if !ok {
		return nil, false
	}
	data, err := json.Marshal(row.data(e))
	if err != nil {
		return nil, false
	}
	var b strings.Builder
	if row.event != "" {
		b.WriteString("event: " + row.event + "\n")
	}
	b.WriteString("data: ")
	b.Write(data)
	b.WriteString("\n\n")
	return []byte(b.String()), true
}

// Wires returns every wire with an error event.
func Wires() []Wire {
	return []Wire{OpenAIChat, OpenAIResponses, AnthropicMessages, GeminiGenerate}
}

// pathWires maps a request path's suffix to the wire its stream is in; the
// first matching row wins, so a longer suffix comes before one it ends
// with.
var pathWires = []struct {
	suffix string
	wire   Wire
}{
	{":streamGenerateContent", GeminiGenerate},
	{"/completions", OpenAIChat},
	{"/responses", OpenAIResponses},
	{"/messages", AnthropicMessages},
}

// WireForPath returns the wire of a stream answering a request to path (a
// query is ignored), or "" when the path names none.
func WireForPath(path string) Wire {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimRight(path, "/")
	for _, row := range pathWires {
		if strings.HasSuffix(path, row.suffix) {
			return row.wire
		}
	}
	return ""
}

// CompleteEvents returns how many leading bytes of b are whole SSE events:
// the end of the last blank line (an empty line ended by CRLF, LF or CR),
// 0 when b holds none. b must start at an event boundary. A CR at the very
// end of b ends an empty line (an LF after it is then a blank line of the
// next bytes, which dispatches nothing), and ends nothing after text, where
// the line's end is not yet known.
func CompleteEvents(b []byte) int {
	end, lineStart := 0, 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != '\n' && c != '\r' {
			continue
		}
		eol := 1
		if c == '\r' && i+1 < len(b) && b[i+1] == '\n' {
			eol = 2
		}
		if i == lineStart {
			end = i + eol
		}
		i += eol - 1
		lineStart = i + 1
	}
	return end
}
