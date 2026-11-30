package aigwadmin

import (
	"errors"
	"strings"
	"testing"
)

var selfHosted = Offer{Kinds: []string{"openai_compatible", "anthropic", "openrouter", "azure_openai", "local", "custom", "gemini"}}

var pooled = Offer{
	Kinds:  []string{"anthropic", "openai_compatible", "openrouter", "azure_openai"},
	Pooled: true,
	AllowedHosts: map[string][]string{
		"anthropic": {"api.anthropic.com"}, "openai_compatible": {"api.openai.com"},
		"openrouter": {"openrouter.ai"}, "azure_openai": {"*.openai.azure.com"},
	},
}

func providerKey() Secret {
	s, _ := ResolveSecret([]Input{{Source: SourceStdin, Present: true, Value: "provider-key-value"}})
	return s
}

// TestPresetRows: one case per preset row, on a self-hosted organization
// that offers every kind.
func TestPresetRows(t *testing.T) {
	want := map[string]struct {
		kind, base string
		noUsage    bool
	}{
		"anthropic":         {"anthropic", "https://api.anthropic.com", false},
		"openai":            {"openai_compatible", "https://api.openai.com", false},
		"openrouter":        {"openrouter", "https://openrouter.ai", false},
		"gemini":            {"gemini", "https://generativelanguage.googleapis.com", false},
		"groq":              {"openai_compatible", "https://api.groq.com", false},
		"mistral":           {"openai_compatible", "https://api.mistral.ai", true},
		"deepseek":          {"openai_compatible", "https://api.deepseek.com", false},
		"xai":               {"openai_compatible", "https://api.x.ai", false},
		"together":          {"openai_compatible", "https://api.together.xyz", true},
		"fireworks":         {"openai_compatible", "https://api.fireworks.ai", true},
		"cerebras":          {"openai_compatible", "https://api.cerebras.ai", true},
		"azure-openai":      {"azure_openai", "https://acme.openai.azure.com", false},
		"openai-compatible": {"openai_compatible", "https://llm.internal.example", false},
	}
	if len(want) != len(Providers()) {
		t.Fatalf("the test covers %d rows, the table has %d", len(want), len(Providers()))
	}
	for _, p := range Providers() {
		w, ok := want[p.ID]
		if !ok {
			t.Fatalf("no case for row %q", p.ID)
		}
		t.Run(p.ID, func(t *testing.T) {
			in := SetupInput{Provider: p.ID, Secret: providerKey()}
			if p.NeedsBaseURL {
				in.BaseURL = w.base
			}
			b, err := PlanSetup(in, selfHosted)
			if err != nil {
				t.Fatalf("PlanSetup: %v", err)
			}
			if b.Kind != w.kind || b.BaseURL != w.base || b.UpstreamID != p.ID || !b.Create || !b.Enabled || b.CredentialMode != "single_org" || b.DataControl != "unspecified" {
				t.Fatalf("body = %+v", b)
			}
			if got := b.NoIncludeUsage != nil && *b.NoIncludeUsage; got != w.noUsage {
				t.Fatalf("no_include_usage = %v, want %v", got, w.noUsage)
			}
			if err := CheckUpstreamID(p.ID); err != nil {
				t.Fatalf("preset id is not an upstream id: %v", err)
			}
		})
	}
}

func TestPlanSetupRules(t *testing.T) {
	noGemini := Offer{Kinds: []string{"openai_compatible", "anthropic"}}
	cases := []struct {
		name     string
		in       SetupInput
		offer    Offer
		wantErr  string
		wantKind string
		advisory string
	}{
		{"unknown provider", SetupInput{Provider: "nope", Secret: providerKey()}, selfHosted, "unknown provider", "", ""},
		{"gemini falls back to the OpenAI-compatible endpoint", SetupInput{Provider: "gemini", Secret: providerKey()}, noGemini, "", "openai_compatible", ""},
		{"needs base URL", SetupInput{Provider: "azure-openai", Secret: providerKey()}, selfHosted, "--base-url", "", ""},
		{"bad base URL", SetupInput{Provider: "openai-compatible", BaseURL: "http://10.0.0.1", Secret: providerKey()}, selfHosted, "plain http", "", ""},
		{"loopback http allowed", SetupInput{Provider: "openai-compatible", BaseURL: "http://127.0.0.1:11434", Secret: providerKey()}, selfHosted, "", "openai_compatible", ""},
		{"bad id", SetupInput{Provider: "openai", UpstreamID: "V1", Secret: providerKey()}, selfHosted, "upstream id", "", ""},
		{"reserved id", SetupInput{Provider: "openai", UpstreamID: "v1", Secret: providerKey()}, selfHosted, "upstream id", "", ""},
		{"no key", SetupInput{Provider: "openai"}, selfHosted, "no provider key", "", ""},
		{"per developer takes no key", SetupInput{Provider: "openai", PerDeveloper: true, Secret: providerKey()}, selfHosted, "per-developer", "", ""},
		{"per developer without key", SetupInput{Provider: "openai", PerDeveloper: true}, selfHosted, "", "openai_compatible", ""},
		{"bad data control", SetupInput{Provider: "openai", DataControl: "nope", Secret: providerKey()}, selfHosted, "data control", "", ""},
		{"hosted: openai allowed", SetupInput{Provider: "openai", Secret: providerKey()}, pooled, "", "openai_compatible", ""},
		{"hosted: groq host is advisory", SetupInput{Provider: "groq", Secret: providerKey()}, pooled, "", "openai_compatible", "does not allow"},
		{"hosted: gemini not offered is advisory", SetupInput{Provider: "gemini", Secret: providerKey()}, pooled, "", "gemini", "does not offer"},
		{"hosted: azure wildcard", SetupInput{Provider: "azure-openai", BaseURL: "https://acme.openai.azure.com", Secret: providerKey()}, pooled, "", "azure_openai", ""},
		{"hosted: azure wrong host is advisory", SetupInput{Provider: "azure-openai", BaseURL: "https://openai.azure.com.evil.example", Secret: providerKey()}, pooled, "", "azure_openai", "does not allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := PlanSetup(tc.in, tc.offer)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if b.Kind != tc.wantKind {
				t.Fatalf("kind = %q, want %q", b.Kind, tc.wantKind)
			}
			if (tc.advisory == "") != (b.Advisory == "") || !strings.Contains(b.Advisory, tc.advisory) {
				t.Fatalf("advisory = %q, want %q", b.Advisory, tc.advisory)
			}
			if tc.in.PerDeveloper != (b.CredentialMode == "per_developer") || b.HasSecret() == tc.in.PerDeveloper {
				t.Fatalf("mode %q secret %v", b.CredentialMode, b.HasSecret())
			}
		})
	}
	if _, err := PlanSetup(SetupInput{Provider: "openai"}, selfHosted); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("no key: %v", err)
	}
}

func TestPlanAdd(t *testing.T) {
	cases := []struct {
		name     string
		in       AddInput
		offer    Offer
		wantErr  string
		advisory string
	}{
		{"ok", AddInput{UpstreamID: "vllm", Kind: "local", BaseURL: "http://localhost:8000", PerDeveloper: true}, selfHosted, "", ""},
		{"kind not listed is advisory", AddInput{UpstreamID: "x", Kind: "bedrock", BaseURL: "https://a.example", Secret: providerKey()}, selfHosted, "", "does not list the bedrock kind"},
		{"hosted host is advisory", AddInput{UpstreamID: "x", Kind: "openai_compatible", BaseURL: "https://api.groq.com", Secret: providerKey()}, pooled, "", "does not list this host"},
		{"no kind", AddInput{UpstreamID: "x", BaseURL: "https://a.example", Secret: providerKey()}, selfHosted, "--kind", ""},
		{"bad url", AddInput{UpstreamID: "x", Kind: "custom", BaseURL: "ftp://a", Secret: providerKey()}, selfHosted, "must be https", ""},
		{"user info", AddInput{UpstreamID: "x", Kind: "custom", BaseURL: "https://u:p@a.example", Secret: providerKey()}, selfHosted, "user info", ""},
		{"no key", AddInput{UpstreamID: "x", Kind: "custom", BaseURL: "https://a.example"}, selfHosted, "no provider key", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := PlanAdd(tc.in, tc.offer)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || b.Name != tc.in.UpstreamID || !b.Create {
				t.Fatalf("body %+v err %v", b, err)
			}
			if (tc.advisory == "") != (b.Advisory == "") || !strings.Contains(b.Advisory, tc.advisory) {
				t.Fatalf("advisory = %q, want %q", b.Advisory, tc.advisory)
			}
		})
	}
}

func TestViewProviders(t *testing.T) {
	views := ViewProviders(pooled)
	got := map[string]bool{}
	for _, v := range views {
		got[v.ID] = v.Offered
		if !v.Offered && v.Reason == "" {
			t.Errorf("%s not offered without a reason", v.ID)
		}
	}
	for id, want := range map[string]bool{"anthropic": true, "openai": true, "openrouter": true, "gemini": false, "groq": false, "azure-openai": true} {
		if got[id] != want {
			t.Errorf("%s offered = %v, want %v", id, got[id], want)
		}
	}
}
