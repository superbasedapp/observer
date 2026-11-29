package timeline

import (
	"encoding/json"
	"strings"
)

// Dialect names a response wire.
type Dialect string

// The wires the mock speaks and the driver parses.
const (
	OpenAIChat      Dialect = "openai-chat"
	OpenAIResponses Dialect = "openai-responses"
	Anthropic       Dialect = "anthropic"
)

// Dialects lists the known dialects.
func Dialects() []Dialect { return []Dialect{OpenAIChat, OpenAIResponses, Anthropic} }

// Kind is what one SSE event is.
type Kind int

// Event kinds.
const (
	KindMeta Kind = iota
	KindHeartbeat
	KindContent
	KindUsage
	KindDone
	KindError
)

func (k Kind) String() string {
	return [...]string{"meta", "heartbeat", "content", "usage", "done", "error"}[k]
}

// Usage is the token usage a response reported.
type Usage struct {
	Input  int64 `json:"input"`
	Output int64 `json:"output"`
	Seen   bool  `json:"seen"`
}

// payload is the union of the fields the rules read, across dialects.
type payload struct {
	Type    string `json:"type"`
	Choices []struct {
		Delta struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []struct {
				Function struct {
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Delta json.RawMessage `json:"delta"`
	Usage *struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
		InputTokens      int64 `json:"input_tokens"`
		OutputTokens     int64 `json:"output_tokens"`
	} `json:"usage"`
	Message *struct {
		Usage *struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	} `json:"message"`
	Response *struct {
		Usage *struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	} `json:"response"`
	Error json.RawMessage `json:"error"`
}

// anthropicDelta is Anthropic's content_block_delta body; Responses' delta is
// a bare string.
type anthropicDelta struct {
	Text        string `json:"text"`
	PartialJSON string `json:"partial_json"`
	Thinking    string `json:"thinking"`
}

func (p *payload) deltaText() string {
	if len(p.Delta) == 0 {
		return ""
	}
	if p.Delta[0] == '"' {
		var s string
		_ = json.Unmarshal(p.Delta, &s)
		return s
	}
	var d anthropicDelta
	_ = json.Unmarshal(p.Delta, &d)
	return d.Text + d.PartialJSON
}

func (p *payload) chatContent() string {
	var b strings.Builder
	for _, c := range p.Choices {
		b.WriteString(c.Delta.Content)
		for _, tc := range c.Delta.ToolCalls {
			b.WriteString(tc.Function.Arguments)
		}
	}
	return b.String()
}

// rule is one classification row: when match holds, the event is kind.
type rule struct {
	name  string
	match func(eventName string, p *payload) bool
	kind  Kind
}

// rules is the ordered table per dialect. The first matching row wins; no
// row matching means KindMeta.
var rules = map[Dialect][]rule{
	OpenAIChat: {
		{"error object", func(_ string, p *payload) bool { return len(p.Error) > 0 && string(p.Error) != "null" }, KindError},
		{"non-empty content or tool arguments", func(_ string, p *payload) bool { return p.chatContent() != "" }, KindContent},
		{"usage chunk", func(_ string, p *payload) bool { return p.Usage != nil }, KindUsage},
		{"role-only or empty delta", func(_ string, p *payload) bool { return len(p.Choices) > 0 }, KindHeartbeat},
	},
	OpenAIResponses: {
		{"error event", func(ev string, p *payload) bool { return p.Type == "error" || ev == "error" }, KindError},
		{"non-empty text or argument delta", func(_ string, p *payload) bool {
			return (p.Type == "response.output_text.delta" || p.Type == "response.function_call_arguments.delta") && p.deltaText() != ""
		}, KindContent},
		{"completed with usage", func(_ string, p *payload) bool { return p.Type == "response.completed" }, KindUsage},
		{"empty delta", func(_ string, p *payload) bool { return strings.HasSuffix(p.Type, ".delta") }, KindHeartbeat},
	},
	Anthropic: {
		{"error event", func(ev string, p *payload) bool { return p.Type == "error" || ev == "error" }, KindError},
		{"non-empty text or json delta", func(_ string, p *payload) bool {
			return p.Type == "content_block_delta" && p.deltaText() != ""
		}, KindContent},
		{"ping", func(_ string, p *payload) bool { return p.Type == "ping" }, KindHeartbeat},
		{"message_delta usage", func(_ string, p *payload) bool { return p.Type == "message_delta" && p.Usage != nil }, KindUsage},
		{"message_start usage", func(_ string, p *payload) bool { return p.Type == "message_start" }, KindUsage},
		{"message_stop", func(_ string, p *payload) bool { return p.Type == "message_stop" }, KindDone},
		{"empty delta", func(_ string, p *payload) bool { return p.Type == "content_block_delta" }, KindHeartbeat},
	},
}

// Classify returns the kind of one SSE event (its event: name and data:
// body) for a dialect, the content bytes it carried, and any usage.
func Classify(d Dialect, eventName, data string) (Kind, int, Usage) {
	k, text, u := ClassifyText(d, eventName, data)
	return k, len(text), u
}

// ClassifyText is Classify returning the content text itself.
func ClassifyText(d Dialect, eventName, data string) (Kind, string, Usage) {
	data = strings.TrimSpace(data)
	if data == "[DONE]" {
		return KindDone, "", Usage{}
	}
	if data == "" {
		return KindHeartbeat, "", Usage{}
	}
	var p payload
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		return KindMeta, "", Usage{}
	}
	u := usageOf(&p)
	for _, r := range rules[d] {
		if r.match(eventName, &p) {
			text := ""
			if r.kind == KindContent {
				text = p.chatContent() + p.deltaText()
			}
			return r.kind, text, u
		}
	}
	return KindMeta, "", u
}

func usageOf(p *payload) Usage {
	switch {
	case p.Usage != nil:
		return Usage{Input: p.Usage.PromptTokens + p.Usage.InputTokens, Output: p.Usage.CompletionTokens + p.Usage.OutputTokens, Seen: true}
	case p.Message != nil && p.Message.Usage != nil:
		return Usage{Input: p.Message.Usage.InputTokens, Output: p.Message.Usage.OutputTokens, Seen: true}
	case p.Response != nil && p.Response.Usage != nil:
		return Usage{Input: p.Response.Usage.InputTokens, Output: p.Response.Usage.OutputTokens, Seen: true}
	}
	return Usage{}
}

// WholeUsage reads usage (and whether there was content) from a non-streamed
// JSON response body of any dialect.
func WholeUsage(body []byte) (Usage, bool) {
	var p struct {
		payload
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Output []struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return Usage{}, false
	}
	has := false
	for _, c := range p.Choices {
		has = has || c.Message.Content != ""
	}
	for _, c := range p.Content {
		has = has || c.Text != ""
	}
	for _, o := range p.Output {
		for _, c := range o.Content {
			has = has || c.Text != ""
		}
	}
	return usageOf(&p.payload), has
}
