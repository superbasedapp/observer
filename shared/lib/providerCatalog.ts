// providerCatalog is the ONE list of model providers the org dashboard offers
// (lane AIGW-B, 2026-11-29). Two surfaces read it: the AI gateway's provider
// picker (web2 lib/aiGatewaySetup.ts builds its presets from the `gateway`
// facet) and the Intelligence page's AI providers form (it joins the
// server's llmprovider catalog on the `llm` facet). Order, labels, grouping
// and search live here once, so the two lists cannot drift apart again.
//
// Each surface still offers only what its server accepts: the gateway keeps
// the kinds and hosts GET /api/org/ai-gateway/upstreams answers, and the
// Intelligence form keeps the entries GET /api/org/intelligence/provider-
// catalog answers (the server owns every default and every rule). A row with
// no facet for a surface is not offered there (Bedrock is gateway-only, a
// local Ollama is Intelligence-only).
//
// Pure data and functions: no React, no fetch, so the plain `node --test`
// runner exercises it.

/** ProviderGroup is the picker section a provider is listed under. */
export type ProviderGroup = "popular" | "more" | "cloud" | "self_hosted";

/** PROVIDER_GROUP_LABELS are the section headings, in display order. */
export const PROVIDER_GROUP_LABELS: Readonly<Record<ProviderGroup, string>> = {
  popular: "Popular",
  more: "More providers",
  cloud: "Cloud platforms",
  self_hosted: "Self-hosted and custom",
};

/** GatewayFacet is how the AI gateway reaches a provider: its upstream kind
 *  and the base URL, with <resource>, <region>, <project> or <location>
 *  where the admin fills one in. */
export interface GatewayFacet {
  kind: string;
  baseUrlTemplate: string;
  /** Whether a shared (pooled) server can serve it: its kind and host are on
   *  the pooled allow-list (internal/aigateway/pooledupstream.go
   *  pooledUpstreamHosts). Bedrock and Vertex are provider extensions a
   *  shared server never builds, so they are false. A test pins this column
   *  to the allow-list (web2 aiGatewayProviders.test.ts, against the fixture
   *  Go writes from it). */
  hosted: boolean;
}

/** ProviderCatalogRow is one provider. */
export interface ProviderCatalogRow {
  /** Stable id: the gateway preset id and the default upstream name. */
  id: string;
  label: string;
  /** The company behind it, shown under the label and searched. */
  vendor: string;
  group: ProviderGroup;
  /** Extra words a search matches (a model family, a product name). */
  keywords?: readonly string[];
  /** The AI gateway facet; absent when the gateway does not serve it. */
  gateway?: GatewayFacet;
  /** The server llmprovider catalog id; absent when Intelligence cannot call it. */
  llm?: string;
}

/** PROVIDER_CATALOG lists every provider, in display order. Google Gemini is
 *  in the popular group, third, beside OpenAI and Anthropic. */
export const PROVIDER_CATALOG: readonly ProviderCatalogRow[] = [
  {
    id: "openai",
    label: "OpenAI",
    vendor: "OpenAI",
    group: "popular",
    keywords: ["gpt", "chatgpt"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.openai.com", hosted: true },
    llm: "openai_compatible",
  },
  {
    id: "anthropic",
    label: "Anthropic",
    vendor: "Anthropic",
    group: "popular",
    keywords: ["claude"],
    gateway: { kind: "anthropic", baseUrlTemplate: "https://api.anthropic.com", hosted: true },
    llm: "anthropic",
  },
  {
    id: "gemini",
    label: "Google Gemini",
    vendor: "Google",
    group: "popular",
    keywords: ["ai studio", "gemma"],
    gateway: { kind: "gemini", baseUrlTemplate: "https://generativelanguage.googleapis.com", hosted: true },
    llm: "gemini",
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    vendor: "OpenRouter",
    group: "popular",
    keywords: ["many models"],
    gateway: { kind: "openrouter", baseUrlTemplate: "https://openrouter.ai/api", hosted: true },
    llm: "openrouter",
  },
  {
    id: "azure",
    label: "Azure OpenAI",
    vendor: "Microsoft",
    group: "popular",
    keywords: ["gpt", "foundry"],
    gateway: { kind: "azure_openai", baseUrlTemplate: "https://<resource>.openai.azure.com", hosted: true },
    llm: "azure_openai",
  },
  {
    id: "gemini-openai",
    label: "Google Gemini (OpenAI-compatible)",
    vendor: "Google",
    group: "more",
    keywords: ["ai studio"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://generativelanguage.googleapis.com", hosted: true },
  },
  {
    id: "groq",
    label: "Groq",
    vendor: "Groq",
    group: "more",
    keywords: ["llama", "open-weight"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.groq.com", hosted: true },
    llm: "groq",
  },
  {
    id: "mistral",
    label: "Mistral",
    vendor: "Mistral AI",
    group: "more",
    keywords: ["codestral"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.mistral.ai", hosted: true },
    llm: "mistral",
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    vendor: "DeepSeek",
    group: "more",
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.deepseek.com", hosted: true },
    llm: "deepseek",
  },
  {
    id: "xai",
    label: "xAI Grok",
    vendor: "xAI",
    group: "more",
    keywords: ["grok"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.x.ai", hosted: true },
    llm: "xai",
  },
  {
    id: "together",
    label: "Together AI",
    vendor: "Together AI",
    group: "more",
    keywords: ["muse", "open-weight"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.together.xyz", hosted: true },
    llm: "together",
  },
  {
    id: "fireworks",
    label: "Fireworks AI",
    vendor: "Fireworks AI",
    group: "more",
    keywords: ["deepseek", "open-weight"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.fireworks.ai", hosted: true },
    llm: "fireworks",
  },
  {
    id: "cerebras",
    label: "Cerebras",
    vendor: "Cerebras",
    group: "more",
    keywords: ["gpt-oss", "open-weight"],
    gateway: { kind: "openai_compatible", baseUrlTemplate: "https://api.cerebras.ai", hosted: true },
    llm: "cerebras",
  },
  {
    id: "bedrock",
    label: "Amazon Bedrock",
    vendor: "AWS",
    group: "cloud",
    keywords: ["amazon", "claude", "llama"],
    gateway: { kind: "bedrock", baseUrlTemplate: "https://bedrock-runtime.<region>.amazonaws.com", hosted: false },
  },
  {
    id: "vertex",
    label: "Google Vertex AI",
    vendor: "Google Cloud",
    group: "cloud",
    keywords: ["gemini", "gcp"],
    gateway: {
      kind: "vertex",
      baseUrlTemplate: "https://<location>-aiplatform.googleapis.com/v1/projects/<project>/locations/<location>/publishers/google",
      hosted: false,
    },
  },
  {
    id: "local",
    label: "Local (Ollama)",
    vendor: "Self-hosted",
    group: "self_hosted",
    keywords: ["ollama", "llama"],
    llm: "local",
  },
  {
    id: "custom",
    label: "Custom (OpenAI-compatible)",
    vendor: "Any OpenAI-compatible endpoint",
    group: "self_hosted",
    llm: "custom",
  },
];

/** providerById returns a catalog row by its id, or null. */
export function providerById(id: string): ProviderCatalogRow | null {
  return PROVIDER_CATALOG.find((r) => r.id === id) ?? null;
}

/** providerByLlmId returns the row whose Intelligence facet is llmId, or null. */
export function providerByLlmId(llmId: string): ProviderCatalogRow | null {
  return PROVIDER_CATALOG.find((r) => r.llm === llmId) ?? null;
}

/** providerSublabel is the line under a provider's name: its vendor and the
 *  words a search should find (so typing "google" or "claude" finds the
 *  right rows in a picker that searches label and sublabel). */
export function providerSublabel(row: ProviderCatalogRow, detail?: string): string {
  const parts = [row.vendor];
  if (detail) parts.push(detail);
  const extra = (row.keywords ?? []).filter((k) => !parts.some((p) => p.toLowerCase().includes(k.toLowerCase())));
  if (extra.length > 0) parts.push(extra.join(", "));
  return parts.join(" · ");
}

/** matchesProviderQuery reports whether a search matches a row: every word
 *  of the query appears in its label, id, vendor or keywords. An empty query
 *  matches everything. */
export function matchesProviderQuery(row: ProviderCatalogRow, query: string): boolean {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const hay = [row.label, row.id, row.vendor, ...(row.keywords ?? [])].join(" ").toLowerCase();
  return words.every((w) => hay.includes(w));
}

/** ProviderPickerOption is one picker row (EntityMultiPickerOption's shape). */
export interface ProviderPickerOption {
  id: string;
  label: string;
  sublabel: string;
  group: string;
}

/** providerPickerOption is a row as a grouped, searchable picker option. */
export function providerPickerOption(row: ProviderCatalogRow, detail?: string): ProviderPickerOption {
  return { id: row.id, label: row.label, sublabel: providerSublabel(row, detail), group: PROVIDER_GROUP_LABELS[row.group] };
}
