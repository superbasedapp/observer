package timeline

import "testing"

// One row per classification rule, per dialect.
func TestClassifyRules(t *testing.T) {
	cases := []struct {
		d     Dialect
		ev    string
		data  string
		want  Kind
		bytes int
	}{
		{OpenAIChat, "", `{"choices":[{"delta":{"role":"assistant","content":""}}]}`, KindHeartbeat, 0},
		{OpenAIChat, "", `{"choices":[{"delta":{"content":"hi"}}]}`, KindContent, 2},
		{OpenAIChat, "", `{"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"{\"a\""}}]}}]}`, KindContent, 4},
		{OpenAIChat, "", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":3}}`, KindUsage, 0},
		{OpenAIChat, "", `{"error":{"message":"x"}}`, KindError, 0},
		{OpenAIChat, "", `[DONE]`, KindDone, 0},
		{OpenAIChat, "", ``, KindHeartbeat, 0},
		{OpenAIChat, "", `not json`, KindMeta, 0},
		{OpenAIResponses, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"ok"}`, KindContent, 2},
		{OpenAIResponses, "", `{"type":"response.output_text.delta","delta":""}`, KindHeartbeat, 0},
		{OpenAIResponses, "", `{"type":"response.function_call_arguments.delta","delta":"{"}`, KindContent, 1},
		{OpenAIResponses, "", `{"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":7}}}`, KindUsage, 0},
		{OpenAIResponses, "", `{"type":"response.created"}`, KindMeta, 0},
		{OpenAIResponses, "error", `{"type":"error"}`, KindError, 0},
		{Anthropic, "ping", `{"type":"ping"}`, KindHeartbeat, 0},
		{Anthropic, "", `{"type":"content_block_delta","delta":{"type":"text_delta","text":"ok"}}`, KindContent, 2},
		{Anthropic, "", `{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{}"}}`, KindContent, 2},
		{Anthropic, "", `{"type":"content_block_delta","delta":{"type":"text_delta","text":""}}`, KindHeartbeat, 0},
		{Anthropic, "", `{"type":"message_start","message":{"usage":{"input_tokens":9,"output_tokens":1}}}`, KindUsage, 0},
		{Anthropic, "", `{"type":"message_delta","usage":{"output_tokens":12}}`, KindUsage, 0},
		{Anthropic, "", `{"type":"message_stop"}`, KindDone, 0},
		{Anthropic, "", `{"type":"content_block_start"}`, KindMeta, 0},
		{Anthropic, "error", `{"type":"error","error":{"type":"overloaded_error"}}`, KindError, 0},
	}
	for i, c := range cases {
		k, n, _ := Classify(c.d, c.ev, c.data)
		if k != c.want || n != c.bytes {
			t.Errorf("row %d (%s %q): got %s/%d, want %s/%d", i, c.d, c.data, k, n, c.want, c.bytes)
		}
	}
}

// The acceptance row: a heartbeat (comment, role-only delta, ping) that
// arrives before the first real token never counts as the first token.
func TestFirstTokenIsNotAHeartbeat(t *testing.T) {
	p := NewParser(OpenAIChat)
	p.Feed([]byte(": keep-alive\n\n"), 100)
	p.Feed([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n"), 200)
	p.Feed([]byte("data: {\"choices\":[{\"delta\":{\"con"), 300)
	p.Feed([]byte("tent\":\"ok\"}}]}\n\n"), 400) // completes at 400
	p.Feed([]byte("data: {\"choices\":[{\"delta\":{\"content\":\" ok\"}}]}\r\n\r\n"), 700)
	p.Feed([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n"), 800)
	tl := p.Close(900)
	if tl.FirstByte != 100 || tl.FirstToken != 400 || tl.End != 900 {
		t.Fatalf("first byte/token/end = %d/%d/%d", tl.FirstByte, tl.FirstToken, tl.End)
	}
	if tl.Heartbeats != 2 || tl.ContentEvents != 2 || tl.MaxGap != 300 || !tl.Done {
		t.Fatalf("timeline %+v", tl)
	}
	if tl.Usage != (Usage{Input: 1000, Output: 2, Seen: true}) {
		t.Fatalf("usage %+v", tl.Usage)
	}

	a := NewParser(Anthropic)
	a.Feed([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1000,\"output_tokens\":1}}}\n\n"), 10)
	a.Feed([]byte("event: ping\ndata: {\"type\":\"ping\"}\n\n"), 20)
	a.Feed([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"), 30)
	a.Feed([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":256}}\n\n"), 40)
	at := a.Close(50)
	if at.FirstToken != 30 || at.Heartbeats != 1 || at.Usage.Input != 1000 || at.Usage.Output != 256 {
		t.Fatalf("anthropic timeline %+v", at)
	}
}

func TestCloseFlushesAnUnterminatedEvent(t *testing.T) {
	p := NewParser(OpenAIResponses)
	p.Feed([]byte(`data: {"type":"response.output_text.delta","delta":"x"}`), 5)
	if tl := p.Close(9); tl.FirstToken != 9 || tl.ContentEvents != 1 {
		t.Fatalf("%+v", tl)
	}
}

func TestWholeUsage(t *testing.T) {
	u, has := WholeUsage([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":4}}`))
	if !has || u.Input != 3 || u.Output != 4 {
		t.Fatalf("%+v %v", u, has)
	}
	u, has = WholeUsage([]byte(`{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":5,"output_tokens":6}}`))
	if !has || u.Input != 5 || u.Output != 6 {
		t.Fatalf("%+v %v", u, has)
	}
	if _, has = WholeUsage([]byte(`{"choices":[{"message":{"content":""}}]}`)); has {
		t.Fatal("empty content")
	}
}

func TestKeepText(t *testing.T) {
	p := NewParser(OpenAIChat)
	p.KeepText = true
	p.Feed([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ab\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"cd\"}}]}\n\n"), 1)
	p.Close(2)
	if p.Text.String() != "abcd" {
		t.Fatalf("%q", p.Text.String())
	}
}
