package load

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

const idPlaceholder = "GWBENCHIDPLACEHOLDER"

// IDDigits is the width of a request id: ' [gwbench:<15 digits>]' is exactly
// 10 cl100k tokens (fixture.json).
const IDDigits = 15

// Body is a request body template with the id spliced in per request.
type Body struct {
	prefix, suffix []byte
}

// NewBody builds the request body for a dialect: the prompt text followed by
// the id marker, max output tokens, and streaming (with include_usage on the
// OpenAI chat wire so every system reports usage the same way).
func NewBody(d timeline.Dialect, model, prompt string, maxTokens int, stream bool) (Body, error) {
	text := prompt + " [gwbench:" + idPlaceholder + "]"
	msgs := []map[string]string{{"role": "user", "content": text}}
	var v map[string]any
	switch d {
	case timeline.OpenAIChat:
		v = map[string]any{"model": model, "messages": msgs, "max_tokens": maxTokens, "stream": stream}
		if stream {
			v["stream_options"] = map[string]bool{"include_usage": true}
		}
	case timeline.OpenAIResponses:
		v = map[string]any{"model": model, "input": text, "max_output_tokens": maxTokens, "stream": stream}
	case timeline.Anthropic:
		v = map[string]any{"model": model, "messages": msgs, "max_tokens": maxTokens, "stream": stream}
	default:
		return Body{}, fmt.Errorf("load: unknown dialect %q", d)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return Body{}, err
	}
	i := bytes.Index(b, []byte(idPlaceholder))
	if i < 0 {
		return Body{}, fmt.Errorf("load: placeholder lost")
	}
	return Body{prefix: b[:i], suffix: b[i+len(idPlaceholder):]}, nil
}

// For returns the body for one id.
func (b Body) For(id string) []byte {
	out := make([]byte, 0, len(b.prefix)+len(id)+len(b.suffix))
	out = append(out, b.prefix...)
	out = append(out, id...)
	return append(out, b.suffix...)
}

// Len is the body size with an id.
func (b Body) Len() int { return len(b.prefix) + IDDigits + len(b.suffix) }

// RequestID formats a run nonce and sequence as 15 digits.
func RequestID(nonce uint32, seq int) string {
	return fmt.Sprintf("%05d%010d", nonce%100000, seq%10_000_000_000)
}
