package modelsampling

import "testing"

func TestRefused(t *testing.T) {
	tests := []struct {
		model string
		want  bool
	}{
		// Anthropic ids, bare, across the generations the table covers.
		{"claude-haiku-5-5", true},
		{"claude-sonnet-5-5", true},
		{"claude-sonnet-5", true},
		{"claude-opus-5-5", true},
		{"claude-opus-4-8", true},
		{"claude-opus-4-7", true},
		{"claude-opus-4-6", true},
		{"claude-sonnet-4-6", true},
		{"claude-haiku-4-5", true},
		{"claude-haiku-4-5-20251001", true},
		{"claude-fable-5-2", true},
		{"claude-mythos-5", true},
		{"claude-mythos", true},
		// Routed and cloud-wrapped ids.
		{"anthropic/claude-haiku-5-5", true},
		{"anthropic/claude-3.5-sonnet:thinking", true},
		{"openrouter/anthropic/claude-opus-4.5", true},
		{"bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0", true},
		{"anthropic.claude-3-5-sonnet-20241022-v2:0", true},
		{"us.anthropic.claude-sonnet-4-5-20250929-v1:0", true},
		{"global.anthropic.claude-haiku-4-5-20251001-v1:0", true},
		{"vertex_ai/claude-sonnet-4-5@20250929", true},
		{"claude-sonnet-4-5@20250929", true},
		// Case and padding.
		{"  Claude-Haiku-5-5 ", true},
		{"ANTHROPIC/CLAUDE-OPUS-5", true},
		// Everything else keeps the request it had.
		{"gpt-5-nano", false},
		{"gpt-4o-mini", false},
		{"o3-mini", false},
		{"openai/gpt-5-nano", false},
		{"gemini-2.5-flash", false},
		{"llama-3.3-70b", false},
		{"meta-llama/Llama-Guard-4-12B", false},
		{"gpt-oss-20b", false},
		{"qwen2.5:1.5b-instruct", false},
		{"team-summariser", false},
		{"anthropic/some-other-model", false},
		{"declaude-1", false},
		{"", false},
		{"   ", false},
	}
	for _, tc := range tests {
		t.Run(tc.model, func(t *testing.T) {
			if got := Refused(tc.model); got != tc.want {
				t.Errorf("Refused(%q) = %v, want %v", tc.model, got, tc.want)
			}
		})
	}
}
