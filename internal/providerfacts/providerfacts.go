package providerfacts

// ProviderDisclosure is one provider's facts in the setup assistant's
// sub-processor disclosure (the member-facing wording is assistantsetup's
// DisclosureFor).
type ProviderDisclosure struct {
	// ID is the platform provider preset id
	// (platformassistant.PlatformProviders).
	ID string
	// Name is the company the disclosure names.
	Name string
	// Service is the API the assistant calls, in words.
	Service string
	// Location is where the company is based.
	Location string
	// Version is this provider's disclosure version: unique per provider,
	// never reused, and raised whenever this provider's wording changes
	// what is disclosed.
	Version int64
}

// providerDisclosures is THE table, one row per platform provider preset
// (assistantsetup's TestDisclosureCoversEveryPlatformProvider pins it). Anthropic keeps
// version 1 and the original wording, so acceptances recorded before this
// table stay valid while the assistant runs on Anthropic. The company names
// and locations are the providers' own public statements; the staff console
// shows them in a warning when staff choose a provider other than Anthropic,
// for staff to check (operator ruling 2026-12-01; no other gate).
var providerDisclosures = []ProviderDisclosure{
	{ID: "anthropic", Name: "Anthropic, PBC", Service: "the Anthropic API", Location: "United States", Version: AnthropicDisclosureVersion},
	{ID: "openrouter", Name: "OpenRouter, Inc.", Service: "the OpenRouter API, which passes each request to the model's own provider", Location: "United States", Version: 101},
	{ID: "openai_compatible", Name: "OpenAI", Service: "the OpenAI API", Location: "United States", Version: 102},
	{ID: "gemini", Name: "Google LLC", Service: "the Gemini API", Location: "United States", Version: 103},
	{ID: "groq", Name: "Groq, Inc.", Service: "the GroqCloud API", Location: "United States", Version: 104},
	{ID: "mistral", Name: "Mistral AI", Service: "the Mistral AI API", Location: "France", Version: 105},
	{ID: "deepseek", Name: "DeepSeek", Service: "the DeepSeek API", Location: "China", Version: 106},
	{ID: "xai", Name: "xAI", Service: "the xAI API", Location: "United States", Version: 107},
	{ID: "together", Name: "Together AI", Service: "the Together AI API", Location: "United States", Version: 108},
	{ID: "fireworks", Name: "Fireworks AI", Service: "the Fireworks AI API", Location: "United States", Version: 109},
	{ID: "cerebras", Name: "Cerebras Systems", Service: "the Cerebras inference API", Location: "United States", Version: 110},
}

// AnthropicDisclosureVersion is Anthropic's disclosure version: the
// original disclosure's (assistantsetup.DisclosureVersion, which
// assistantsetup's TestDisclosureFollowsTheProvider holds it to).
const AnthropicDisclosureVersion int64 = 1

// ProviderDisclosures returns the table (a copy).
func ProviderDisclosures() []ProviderDisclosure {
	return append([]ProviderDisclosure(nil), providerDisclosures...)
}

// ProviderDisclosureFor is the table's row for one provider preset id.
func ProviderDisclosureFor(id string) (ProviderDisclosure, bool) {
	for _, d := range providerDisclosures {
		if d.ID == id {
			return d, true
		}
	}
	return ProviderDisclosure{}, false
}

// HostFact is the company behind an AI gateway upstream host that no
// platform provider preset covers (the hosted AI gateway's data-flow
// notice, internal/orgserver/aigwnotice, lists it by company, not by host
// pattern).
type HostFact struct {
	// Host is the host pattern exactly as the hosted gateway's pooled
	// allow-list writes it (aigateway.PooledProviders).
	Host string
	// Name is the company.
	Name string
	// Service is the API, in words.
	Service string
	// Location is the country the company is based in.
	Location string
}

// hostFacts is the table, one row per pooled host no preset names. It is
// apart from providerDisclosures because that table holds exactly the
// platform assistant's presets (TestDisclosureCoversEveryPlatformProvider),
// and the setup assistant never calls these hosts. The company names and
// countries are the companies' own public statements.
var hostFacts = []HostFact{
	{Host: "*.openai.azure.com", Name: "Microsoft Corporation", Service: "the Azure OpenAI Service, on your organization's own Azure resource", Location: "United States"},
}

// HostFactFor is the table's row for one pooled host pattern.
func HostFactFor(host string) (HostFact, bool) {
	for _, h := range hostFacts {
		if h.Host == host {
			return h, true
		}
	}
	return HostFact{}, false
}
