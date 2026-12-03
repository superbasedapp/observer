package modelsampling

import "strings"

// refusingFamilies is the table of bare model-id prefixes whose models
// refuse sampling parameters. It is walked as a set (any match wins); a family
// is one more row.
var refusingFamilies = []string{
	// Anthropic: claude-haiku-5-5, claude-sonnet-5-5, claude-opus-4-8,
	// claude-fable-5-2, claude-mythos-5, claude-sonnet-4-6, ...
	"claude-",
}

// Refused reports whether the model refuses temperature, top_p and
// top_k, so a request builder leaves them out and the model's default
// applies. It matches the bare id and the ids a router or cloud puts around
// it: "anthropic/claude-haiku-5-5" (OpenRouter, LiteLLM),
// "bedrock/anthropic.claude-..." and "us.anthropic.claude-..." (Bedrock) and
// "claude-sonnet-4-5@20250929" (Vertex). Matching is case-insensitive. An
// empty or unknown id is false, so a model this table does not know keeps
// the request it had. Pure.
func Refused(model string) bool {
	id := bareID(model)
	for _, prefix := range refusingFamilies {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// bareID lowercases a model id and strips the routing around it: everything
// up to the last "/" (a provider or router prefix) and a Bedrock
// "<region>.anthropic." prefix.
func bareID(model string) string {
	id := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndexByte(id, '/'); i >= 0 {
		id = id[i+1:]
	}
	if i := strings.Index(id, "anthropic."); i >= 0 {
		id = id[i+len("anthropic."):]
	}
	return id
}
