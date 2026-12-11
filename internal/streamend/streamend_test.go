package streamend

import (
	"testing"
)

// TestEventRows pins each wire's error event, one row per wire, and that
// every wire has one.
func TestEventRows(t *testing.T) {
	e := Error{Status: 403, Type: "permission_error", Code: "output_blocked", Message: "blocked"}
	cases := []struct {
		wire Wire
		want string
	}{
		{OpenAIChat, `data: {"error":{"code":"output_blocked","message":"blocked","param":null,"type":"permission_error"}}` + "\n\n"},
		{OpenAIResponses, "event: error\n" + `data: {"code":"output_blocked","error":{"code":"output_blocked","message":"blocked","param":null,"type":"permission_error"},"message":"blocked","param":null,"type":"error"}` + "\n\n"},
		{AnthropicMessages, "event: error\n" + `data: {"error":{"details":{"error_code":"output_blocked"},"message":"blocked","type":"permission_error"},"type":"error"}` + "\n\n"},
		{GeminiGenerate, `data: {"error":{"code":403,"message":"blocked","status":"PERMISSION_DENIED"},"reason":"output_blocked"}` + "\n\n"},
	}
	seen := map[Wire]bool{}
	for _, c := range cases {
		seen[c.wire] = true
		got, ok := Event(c.wire, e)
		if !ok || string(got) != c.want {
			t.Errorf("%s:\n got %q (%v)\nwant %q", c.wire, got, ok, c.want)
		}
	}
	for _, w := range Wires() {
		if !seen[w] {
			t.Errorf("wire %s has no test row", w)
		}
	}
	if _, ok := Event("unknown", e); ok {
		t.Error("a wire with no row produced an event")
	}
}

func TestGeminiStatus(t *testing.T) {
	cases := map[int]string{403: "PERMISSION_DENIED", 422: "INVALID_ARGUMENT", 418: geminiStatusDefault4xx, 502: geminiStatusDefault5xx}
	for status, want := range cases {
		if got := geminiStatus(status); got != want {
			t.Errorf("%d: %q, want %q", status, got, want)
		}
	}
}

func TestWireForPath(t *testing.T) {
	cases := []struct {
		path string
		want Wire
	}{
		{"/v1/chat/completions", OpenAIChat},
		{"/up/app/v1/chat/completions/", OpenAIChat},
		{"/v1/completions", OpenAIChat},
		{"/v1/responses", OpenAIResponses},
		{"/v1/messages", AnthropicMessages},
		{"/v1beta/models/gemini-3-flash:streamGenerateContent?alt=sse", GeminiGenerate},
		{"/v1/projects/p/locations/l/publishers/google/models/m:streamGenerateContent", GeminiGenerate},
		{"/v1/messages/count_tokens", ""},
		{"/v1/embeddings", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := WireForPath(c.path); got != c.want {
			t.Errorf("%q: %q, want %q", c.path, got, c.want)
		}
	}
}

func TestCompleteEvents(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
	}{
		{"empty", "", 0},
		{"one whole event", "data: a\n\n", 9},
		{"whole then partial", "data: a\n\ndata: {\"b", 9},
		{"partial line", "data: {\"b", 0},
		{"line ended, event not", "data: a\n", 0},
		{"two events", "event: x\ndata: a\n\ndata: b\n\n", 27},
		{"CRLF", "data: a\r\n\r\n", 11},
		{"CR", "data: a\r\r", 9},
		{"CR ending an empty line at the end", "data: a\r\n\r", 10},
		{"CR after text at the end", "data: a\r", 0},
		{"mixed", "data: a\r\n\ndata: b\n", 10},
	}
	for _, c := range cases {
		if got := CompleteEvents([]byte(c.in)); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
