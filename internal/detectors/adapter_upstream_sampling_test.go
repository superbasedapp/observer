package detectors

import (
	"encoding/json"
	"testing"
)

// TestUpstreamRowsSendNoTemperatureToAModelThatRefusesIt: the three
// OpenAI-compatible upstream rows pin temperature 0 so a guard model's
// verdicts repeat, except for a model that refuses sampling parameters (a
// Claude model behind an OpenAI-compatible upstream, which answers a
// temperature with a 400): the field is left out there. Every other model
// keeps temperature 0 (the recorded request fixtures pin the rest of the body).
func TestUpstreamRowsSendNoTemperatureToAModelThatRefusesIt(t *testing.T) {
	kinds := []Kind{KindLlamaGuard, KindPromptGuard, KindUpstreamPHI}
	models := []struct {
		model    string
		wantTemp bool
	}{
		{"meta-llama/Llama-Guard-4-12B", true},
		{"gpt-4o-mini", true},
		{"claude-haiku-5-5", false},
		{"claude-sonnet-5-5", false},
		{"anthropic/claude-opus-4-8", false},
		{"claude-haiku-4-5", false},
	}
	for _, kind := range kinds {
		for _, m := range models {
			t.Run(string(kind)+"/"+m.model, func(t *testing.T) {
				row, ok := Lookup(kind)
				if !ok {
					t.Fatalf("no adapter row for %s", kind)
				}
				reqs, err := row.Build(Config{ID: "d", Kind: kind, Enabled: true, UpstreamID: "up", Model: m.model}, Input{Segments: []string{"some text"}})
				if err != nil {
					t.Fatal(err)
				}
				if len(reqs) != 1 {
					t.Fatalf("requests = %d, want 1", len(reqs))
				}
				var body map[string]any
				if err := json.Unmarshal(reqs[0].Body, &body); err != nil {
					t.Fatalf("body is not JSON: %v", err)
				}
				temp, has := body["temperature"]
				if has != m.wantTemp {
					t.Fatalf("temperature sent = %v, want %v (body %s)", has, m.wantTemp, reqs[0].Body)
				}
				if has && temp != float64(0) {
					t.Errorf("temperature = %v, want 0", temp)
				}
				if body["model"] != m.model {
					t.Errorf("model = %v, want %q", body["model"], m.model)
				}
				if _, ok := body["max_tokens"]; !ok {
					t.Errorf("max_tokens missing: %s", reqs[0].Body)
				}
			})
		}
	}
}
