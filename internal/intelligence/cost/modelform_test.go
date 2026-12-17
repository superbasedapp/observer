package cost

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// LANE L-495 part 7: a model id in a local runtime's tag form never takes a
// guessed price from a row nobody set for it.

// TestModelFormRules pins modelFormRules one case per row, in table order:
// every form that legitimately carries a colon is recognised before the
// local-runtime tag, and keeps the ladder it had.
func TestModelFormRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		form   modelForm
		ids    []string
		policy guessPolicy
	}{
		{formRuntimeNamed, []string{"ollama/qwen3-coder:30b", "ollama/gemma3:1b", "ollama/some-future-model"}, guessRuntimeRow},
		{formPlain, []string{"claude-sonnet-4", "openrouter/anthropic/claude-opus-5", "qwen2.5-coder-32b"}, guessAny},
		{formFreeVariant, []string{"nvidia/nemotron-3-super-120b-a12b:free", "gpt-oss-120b:free"}, guessAny},
		{formRouterPrefix, []string{"capi:claude-sonnet-4", "sweagent-capi:gpt-5"}, guessAny},
		{formFineTune, []string{"ft:gpt-4o-mini-2024-07-18:acme::abc123"}, guessAny},
		{formAWSARN, []string{"arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"}, guessAny},
		{formBedrockVersion, []string{
			"anthropic.claude-3-5-sonnet-20240620-v1:0", "us.anthropic.claude-opus-5:v1",
			"anthropic.claude-v2:1", "amazon.nova-pro-v1:0", "amazon.titan-text-express-v1:0:8k",
		}, guessAny},
		{formProviderVariant, []string{
			"anthropic/claude-3.7-sonnet:thinking", "openai/gpt-5:online", "meta-llama/llama-3.3-70b:nitro",
			"x:beta", "x:extended", "x:floor", "x:exacto",
		}, guessAny},
		{formLocalTag, []string{
			"qwen2.5:1.5b-instruct", // name:size-variant (the live case)
			"llama3.2:3b",           // name:size
			"llama3:latest",         // name:latest
			"library/llama3:8b",     // with a namespace
			"hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF:Q4_K_M", // a quantisation tag
			"gemma4:e4b", "mixtral:8x7b", "mxbai-embed-large:335m", "kimi-k2:1t-cloud",
			"gpt-oss:120b-cloud", "phi3:mini-128k", "mistral:v0.3", "codellama:7b-code",
			"llama3.1:8b-instruct-fp16",
		}, guessCustomOnly},
		{formOtherColon, []string{"all-minilm:l6-v2", "vendor:something-else"}, guessAny},
	}
	if len(cases) != len(modelFormRules) {
		t.Fatalf("%d cases for %d rules: every rule needs its own case", len(cases), len(modelFormRules))
	}
	for i, tc := range cases {
		rule := modelFormRules[i]
		if rule.form != tc.form {
			t.Errorf("rule %d is %q, want %q (the table order decides)", i, rule.form, tc.form)
		}
		if rule.policy != tc.policy {
			t.Errorf("%s: policy %d, want %d", tc.form, rule.policy, tc.policy)
		}
		for _, id := range tc.ids {
			if got := formOf(id); got.form != tc.form {
				t.Errorf("formOf(%q) = %q, want %q", id, got.form, tc.form)
			}
		}
	}
}

// TestLocalTagsTakeNoGuessedPrice: before this lane each of these took a
// hosted family's price from the built-in table (qwen2.5:1.5b-instruct priced
// as "qwen" at 0.78/3.90 per million tokens). Now none has a price.
func TestLocalTagsTakeNoGuessedPrice(t *testing.T) {
	t.Parallel()
	tb := NewTable()
	for _, id := range []string{
		"qwen2.5:1.5b-instruct", "gpt-oss:20b", "gpt-oss:120b-cloud", "mistral:v0.3",
		"deepseek-r1:7b", "qwen3-coder:480b-cloud", "kimi-k2:1t-cloud", "llama3:latest",
		"library/llama3:8b",
	} {
		if p, src, ok := tb.LookupWithSource(id); ok || src != PricingSourceMiss {
			t.Errorf("LookupWithSource(%q) = %+v, %q, %v: a local runtime's tag must not take a family price", id, p, src, ok)
		}
		if key, ok := tb.ResolveModelKey(id); ok {
			t.Errorf("ResolveModelKey(%q) = %q: the key ladder must agree with the price ladder", id, key)
		}
	}
}

// TestColonFormsKeepTheirPrice pins the forms that legitimately carry a
// colon: each resolves exactly as it did before the local-tag rule.
func TestColonFormsKeepTheirPrice(t *testing.T) {
	t.Parallel()
	tb := NewTable()
	cases := []struct {
		id      string
		ok      bool
		src     PricingSource
		key     string
		in, out float64
	}{
		{"nvidia/nemotron-3-super-120b-a12b:free", true, PricingSourceExact, "nvidia/nemotron-3-super-120b-a12b:free", 0, 0},
		{"capi:claude-sonnet-4", true, PricingSourceFamily, "claude-sonnet-4", 3, 15},
		{"sweagent-capi:gpt-5", true, PricingSourceFamily, "gpt-5", 1.25, 10},
		{"openai/gpt-5:online", true, PricingSourceFamily, "gpt-5", 1.25, 10},
		{"ollama/qwen3-coder:30b", true, PricingSourceFamily, "ollama", 0, 0},
		{"anthropic.claude-3-5-sonnet-20240620-v1:0", false, PricingSourceMiss, "", 0, 0},
		{"us.anthropic.claude-opus-5:v1", false, PricingSourceMiss, "", 0, 0},
		{"ft:gpt-4o-mini-2024-07-18:acme::abc123", false, PricingSourceMiss, "", 0, 0},
	}
	for _, tc := range cases {
		p, src, ok := tb.LookupWithSource(tc.id)
		key, _ := tb.ResolveModelKey(tc.id)
		if ok != tc.ok || src != tc.src || key != tc.key || p.Input != tc.in || p.Output != tc.out {
			t.Errorf("%q: ok=%v src=%q key=%q in=%v out=%v, want ok=%v src=%q key=%q in=%v out=%v",
				tc.id, ok, src, key, p.Input, p.Output, tc.ok, tc.src, tc.key, tc.in, tc.out)
		}
	}
}

// TestLocalTagCustomRowsStillPrice: a local tag IS priced by an exact row, by
// a row the developer set, or by a row the organization set, and never by a
// price-list row.
func TestLocalTagCustomRowsStillPrice(t *testing.T) {
	t.Parallel()
	const id = "qwen2.5:1.5b-instruct"
	cases := []struct {
		name    string
		cfg     config.IntelligenceConfig
		org     []OrgPrice
		auth    bool
		ok      bool
		src     PricingSource
		in, out float64
	}{
		{"the developer's own exact row", localCfg(id, 0.1, 0.2), nil, false, true, PricingSourceLocal, 0.1, 0.2},
		{"the developer's own family row", localCfg("qwen2.5", 0.3, 0.4), nil, false, true, PricingSourceLocal, 0.3, 0.4},
		{"the organization's own family row", config.IntelligenceConfig{}, []OrgPrice{orgRow("qwen", 0.5, 0.6)}, true, true, PricingSourceOrg, 0.5, 0.6},
		{"a price-list exact row", config.IntelligenceConfig{}, []OrgPrice{priceListRow(id, 0.7, 0.8)}, false, true, PricingSourceOrg, 0.7, 0.8},
		{"a price-list family row does not", config.IntelligenceConfig{}, []OrgPrice{priceListRow("qwen2.5", 0.7, 0.8)}, false, false, PricingSourceMiss, 0, 0},
		{"the built-in family row does not", config.IntelligenceConfig{}, nil, false, false, PricingSourceMiss, 0, 0},
	}
	for _, tc := range cases {
		e := NewEngine(tc.cfg)
		if tc.org != nil {
			e.SetOrgRows(tc.org, 1, tc.auth)
		}
		p, src, ok := e.Table().LookupWithSource(id)
		if ok != tc.ok || src != tc.src || p.Input != tc.in || p.Output != tc.out {
			t.Errorf("%s: ok=%v src=%q in=%v out=%v, want ok=%v src=%q in=%v out=%v",
				tc.name, ok, src, p.Input, p.Output, tc.ok, tc.src, tc.in, tc.out)
		}
	}
}
