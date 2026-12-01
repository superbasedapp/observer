package platformassistant

// The provider presets the platform assistant may call: every entry of the
// org provider catalog (internal/orgserver/llmprovider.Catalog) that has a
// fixed public https endpoint. Entries with no endpoint of their own (a
// per-resource Azure host, a custom server) or a loopback or private one (a
// local model) are never here: the pooled sidecar shares org-api's network,
// so it must never call an address a row or a tenant chose.
//
// The table is a copy because this package (and the cloud composer that
// calls it) may not import the org server. Two drift tests keep it honest:
// internal/orgserver/llmprovider's TestPlatformProvidersMatchTheCatalog
// derives the eligible set from the catalog and compares it with this
// table, and TestPlatformProvidersMatchTheGateway compares it with the
// harness gateway's own copy (harness-gateway/src/providers/
// platform-providers.ts), which pins every platform call's endpoint.

// PlatformProvider is one eligible preset, as the staff console shows it.
type PlatformProvider struct {
	ID      string
	Kind    string
	Label   string
	BaseURL string
}

// platformProviders is the eligible presets, in the catalog's order.
var platformProviders = []PlatformProvider{
	{ID: "openrouter", Kind: "openrouter", Label: "OpenRouter", BaseURL: "https://openrouter.ai/api/v1"},
	{ID: "anthropic", Kind: "anthropic", Label: "Anthropic", BaseURL: "https://api.anthropic.com"},
	{ID: "openai_compatible", Kind: "openai_compatible", Label: "OpenAI", BaseURL: "https://api.openai.com/v1"},
	{ID: "gemini", Kind: "openai_compatible", Label: "Google Gemini", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai"},
	{ID: "groq", Kind: "openai_compatible", Label: "Groq", BaseURL: "https://api.groq.com/openai/v1"},
	{ID: "mistral", Kind: "openai_compatible", Label: "Mistral", BaseURL: "https://api.mistral.ai/v1"},
	{ID: "deepseek", Kind: "openai_compatible", Label: "DeepSeek", BaseURL: "https://api.deepseek.com/v1"},
	{ID: "xai", Kind: "openai_compatible", Label: "xAI Grok", BaseURL: "https://api.x.ai/v1"},
	{ID: "together", Kind: "openai_compatible", Label: "Together AI", BaseURL: "https://api.together.xyz/v1"},
	{ID: "fireworks", Kind: "openai_compatible", Label: "Fireworks AI", BaseURL: "https://api.fireworks.ai/inference/v1"},
	{ID: "cerebras", Kind: "openai_compatible", Label: "Cerebras", BaseURL: "https://api.cerebras.ai/v1"},
}

// PlatformProviders returns the eligible presets (a copy).
func PlatformProviders() []PlatformProvider {
	return append([]PlatformProvider(nil), platformProviders...)
}

// LookupProvider is the Catalog.Provider of the platform's table: an
// eligible preset by id. Any other id (a known catalog entry that is not
// eligible included) is not found, which Resolve refuses as
// not_platform_eligible.
func LookupProvider(id string) (Provider, bool) {
	for _, p := range platformProviders {
		if p.ID == id {
			return Provider{ID: p.ID, Kind: p.Kind, BaseURL: p.BaseURL, Eligible: true}, true
		}
	}
	return Provider{}, false
}
