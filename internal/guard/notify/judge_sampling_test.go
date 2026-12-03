package notify

import (
	"encoding/json"
	"testing"
)

// TestBuildJudgeRequest_Temperature: the judge pins temperature 0 so its
// verdicts repeat, except for a model that refuses sampling parameters (a
// Claude model behind an OpenAI-compatible endpoint answers a temperature with
// a 400), which gets none. The rest of the body is the same either way.
func TestBuildJudgeRequest_Temperature(t *testing.T) {
	for _, tc := range []struct {
		model    string
		wantTemp bool
	}{
		{"gpt-4o-mini", true},
		{"qwen2.5:1.5b-instruct", true},
		{"claude-haiku-5-5", false},
		{"claude-sonnet-4-6", false},
		{"anthropic/claude-opus-4-8", false},
		{"us.anthropic.claude-sonnet-4-5-20250929-v1:0", false},
	} {
		t.Run(tc.model, func(t *testing.T) {
			req, err := BuildJudgeRequest("https://j/v1/chat/completions", tc.model, "", JudgeContext{RuleID: "R-180", Decision: "flag"})
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			if err := json.Unmarshal(req.Body, &body); err != nil {
				t.Fatalf("body: %v", err)
			}
			temp, has := body["temperature"]
			if has != tc.wantTemp {
				t.Fatalf("temperature sent = %v, want %v (body %s)", has, tc.wantTemp, req.Body)
			}
			if has && temp != float64(0) {
				t.Errorf("temperature = %v, want 0", temp)
			}
			if body["model"] != tc.model {
				t.Errorf("model = %v, want %q", body["model"], tc.model)
			}
			if msgs, _ := body["messages"].([]any); len(msgs) != 2 {
				t.Errorf("messages = %v, want the system and the user turn", body["messages"])
			}
		})
	}
}
