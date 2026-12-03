package admission

import "testing"

// TestGatewayProviderMap pins one row per AI gateway upstream kind: its
// allow.providers name, or unmapped (P6).
func TestGatewayProviderMap(t *testing.T) {
	cases := []struct {
		kind     string
		provider string
		mapped   bool
	}{
		{"openai_compatible", "openai", true},
		{"anthropic", "anthropic", true},
		{"openrouter", "openrouter", true},
		{"azure_openai", "azure_openai", true},
		{"gemini", "gemini", true},
		{"vertex", "vertex", true},
		{"bedrock", "bedrock", true},
		{"local", "local", true},
		{"custom", "", false},
		{"", "", false},
		{"not_a_kind", "", false},
		{" Anthropic ", "anthropic", true},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			p, ok := GatewayProvider(c.kind)
			if p != c.provider || ok != c.mapped {
				t.Fatalf("GatewayProvider(%q) = %q, %v; want %q, %v", c.kind, p, ok, c.provider, c.mapped)
			}
		})
	}
	// Every table row is covered above.
	for _, r := range gatewayProviders {
		found := false
		for _, c := range cases {
			if c.kind == r.kind {
				found = true
			}
		}
		if !found {
			t.Errorf("map row %q has no test row", r.kind)
		}
	}
}

// TestGatewayAllowListDenial pins the gateway allow check: a mapped kind is
// matched by its provider name, an unmapped kind is refused by a non-empty
// allow.providers with the D8 reason, and an empty provider list never
// refuses on the kind.
func TestGatewayAllowListDenial(t *testing.T) {
	providers := &AllowList{Providers: []string{"anthropic", "openai"}}
	cases := []struct {
		name   string
		allow  *AllowList
		model  string
		kinds  []string
		crit   string
		reason string
	}{
		{"mapped and listed", providers, "m", []string{"anthropic"}, "", ""},
		{"openai-compatible is openai", providers, "m", []string{"openai_compatible"}, "", ""},
		{"mapped, not listed", providers, "m", []string{"gemini"}, CriterionAllowProvider, ReasonAllowProvider},
		{"unmapped kind refused", providers, "m", []string{"custom"}, CriterionAllowProvider, ReasonProviderUnmapped},
		{"no provider list: unmapped admitted", &AllowList{Models: []string{"m"}}, "m", []string{"custom"}, "", ""},
		{"model checked first", &AllowList{Models: []string{"x"}, Providers: []string{"anthropic"}}, "m", []string{"custom"}, CriterionAllowModel, ReasonAllowModel},
		{"nil allow-list", nil, "m", []string{"custom"}, "", ""},
		// Review H1: every attempt's kind is checked, not only the first.
		{"every attempt listed", providers, "m", []string{"anthropic", "openai_compatible"}, "", ""},
		{"fallback to a forbidden kind refused", &AllowList{Providers: []string{"anthropic"}}, "m", []string{"anthropic", "gemini"}, CriterionAllowProvider, ReasonAllowProvider},
		{"fallback to custom refused", providers, "m", []string{"anthropic", "custom"}, CriterionAllowProvider, ReasonProviderUnmapped},
		{"no kind at all refused", providers, "m", nil, CriterionAllowProvider, ReasonAllowProvider},
		{"no kind, no provider list admitted", &AllowList{Models: []string{"m"}}, "m", nil, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			crit, reason, denied := GatewayAllowListDenial(c.allow, c.model, nil, c.kinds)
			if crit != c.crit || reason != c.reason || denied != (c.crit != "") {
				t.Fatalf("got %q %q %v; want %q %q", crit, reason, denied, c.crit, c.reason)
			}
		})
	}
}
