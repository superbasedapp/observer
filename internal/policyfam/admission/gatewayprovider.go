package admission

import "strings"

// gatewayprovider.go maps the AI gateway's resolved upstream kind onto the
// provider vocabulary a policy's allow.providers is written in (decision D1,
// provisional ruling P6 confirmed by the operator 2026-12-02; apps seam build
// contract 2.5). The gateway's app gate knows only the resolved upstream's
// kind (aigateway.ProviderKind), never the SDK's provider name, so this table
// is the one place the two vocabularies meet.
//
// The provider names are the SDKs' own (sdk/*/aigateway: "openai" is OpenAI
// and every OpenAI-compatible client, "anthropic", "azure_openai"), so one
// allow.providers list means the same on /v1/sdk/admit, on the machine edge
// and at the gateway. A kind with no row is UNMAPPED: under a non-empty
// allow.providers it is refused with a D8 reason (why, then the next step),
// never silently allowed.

// gatewayProviderRow is one upstream kind and the provider name it is for an
// allow-list.
type gatewayProviderRow struct {
	kind     string
	provider string
}

// gatewayProviders is the map, one row per aigateway.ProviderKind the gateway
// resolves (internal/aigateway/provider.go, kindtables.go). "custom" has no
// row on purpose: a custom endpoint names no vendor, so an allow-list cannot
// say whether it admits it. openai_compatible maps to "openai", the SDKs'
// name for the OpenAI wire whatever the host (Groq, Mistral, DeepSeek...); a
// policy that must tell those apart lists models (allow.models).
var gatewayProviders = []gatewayProviderRow{
	{kind: "openai_compatible", provider: "openai"},
	{kind: "anthropic", provider: "anthropic"},
	{kind: "openrouter", provider: "openrouter"},
	{kind: "azure_openai", provider: "azure_openai"},
	{kind: "gemini", provider: "gemini"},
	{kind: "vertex", provider: "vertex"},
	{kind: "bedrock", provider: "bedrock"},
	{kind: "local", provider: "local"},
}

// GatewayProvider is the allow.providers name of an AI gateway upstream
// kind, and whether the kind has one (an unmapped kind is refused by a
// non-empty allow.providers, GatewayAllowListDenial). The kind is compared
// case-insensitively after trimming.
func GatewayProvider(kind string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	for _, r := range gatewayProviders {
		if r.kind == k {
			return r.provider, true
		}
	}
	return "", false
}

// ReasonProviderUnmapped is the D8 reason of a gateway call refused because
// its upstream's kind names no provider an allow-list can match: why, then
// the next step.
const ReasonProviderUnmapped = "This app's policy allows only some providers, and this gateway upstream's provider cannot be named (a custom endpoint). Ask an admin to use a named upstream kind, or to list this app's models in allow.models instead of allow.providers."

// GatewayAllowListDenial is AllowListDenial for a call through the AI
// gateway. kinds are the upstream kinds of EVERY attempt the gateway may
// dial for the call (the first attempt, each fallback, and the real upstream
// of a translated attempt, never the client's dialect): under a non-empty
// allow.providers each of them must be mapped (GatewayProvider) and listed,
// so a fallback or a translated attempt can never reach a provider the
// policy forbids (review H1). A kind with no name is refused (criterion
// allow.provider, ReasonProviderUnmapped); no kind at all is refused too
// (fail closed). The model check runs first, exactly as AllowListDenial's.
func GatewayAllowListDenial(a *AllowList, model string, models []string, kinds []string) (criterion, reason string, denied bool) {
	if a == nil {
		return "", "", false
	}
	if crit, why, ok := AllowListDenial(&AllowList{Models: a.Models}, model, models, ""); ok {
		return crit, why, true
	}
	if len(a.Providers) == 0 {
		return "", "", false
	}
	if len(kinds) == 0 {
		return CriterionAllowProvider, ReasonAllowProvider, true
	}
	for _, k := range kinds {
		provider, mapped := GatewayProvider(k)
		if !mapped {
			return CriterionAllowProvider, ReasonProviderUnmapped, true
		}
		if !allowListAdmits(a.Providers, provider) {
			return CriterionAllowProvider, ReasonAllowProvider, true
		}
	}
	return "", "", false
}
