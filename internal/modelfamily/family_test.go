package modelfamily

import "testing"

func TestStripRouterPrefix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"auto", ""},
		{"claude-sonnet-4-5", ""},
		{"capi:claude-sonnet-4-5", "claude-sonnet-4-5"},
		{"sweagent-capi:gpt-5", "gpt-5"},
		{"openrouter/anthropic/claude-opus-4", "claude-opus-4"},
		{"capi:openai/gpt-5", "gpt-5"},
		{"provider/", ""},
		{"capi:", ""},
	} {
		if got := StripRouterPrefix(tc.in); got != tc.want {
			t.Errorf("StripRouterPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestFamilyIsTotal pins model-family totality: every input, representative
// or exotic, maps to a member of the closed Families set, and the map
// version is non-empty. It moved here from tests/invariant/aggregate_test.go
// when the aggregate rail was retired in v1.49.1; the normalizer stays core.
func TestFamilyIsTotal(t *testing.T) {
	inSet := map[string]bool{}
	for _, f := range Families {
		inSet[f] = true
	}
	samples := []string{
		"claude-opus-4-8", "claude-sonnet-5", "claude-haiku-4-5",
		"gpt-5", "gpt-5-mini", "gpt-5.4-nano", "gemini-3.1-pro-preview",
		"gemini-3.5-flash", "grok-4.5", "openai/gpt-oss-120b",
		"nvidia/nemotron-3-super-120b-a12b", "moonshotai/kimi-k2.6",
		// exotic / must collapse to "other"
		"", "<unknown>", "gpt-4o", "composer-2.5", "kilo-auto/free",
		"SECRET_EXOTIC_MODEL_zzz_9000", "some.random/thing:free",
	}
	for _, m := range samples {
		if !inSet[Family(m)] {
			t.Errorf("Family(%q) = %q is outside the closed vocabulary", m, Family(m))
		}
	}
	if FamilyMapVersion == "" {
		t.Error("FamilyMapVersion must be non-empty")
	}
}
