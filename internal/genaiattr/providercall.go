package genaiattr

import "strings"

// A model call the app's instrumentation missed still leaves a trace: the
// HTTP client span of the request (Next.js's `fetch POST
// https://api.openai.com/v1/responses`, an undici, httpx or requests span).
// It has no model, no tokens and no OpenInference/GenAI kind, so the mappers
// classify it as a plain chain step and the trace reads "no model calls".
// ProviderCall names the provider such a span called, from its host, so the
// read side can say "model call seen, not instrumented" (decision L-455)
// instead of a silent chain span. It never invents a model or tokens: the
// span stays unpriced.

// providerHost is one row of the provider-host table: a host matches when it
// equals Exact, or when it starts with Prefix and ends with Suffix.
type providerHost struct {
	Provider string // the gen_ai.provider.name value the host belongs to
	Exact    string
	Prefix   string
	Suffix   string
}

// providerHosts is THE table of model-provider API hosts the mappers
// recognise, walked top-down. A new provider is one row (and one row in each
// SDK's own host table, sdk/typescript/src/missedcalls.ts and
// sdk/python/superbased_sdk/_missedcalls.py).
var providerHosts = []providerHost{
	{Provider: "openai", Exact: "api.openai.com"},
	{Provider: "anthropic", Exact: "api.anthropic.com"},
	{Provider: "gcp.gemini", Exact: "generativelanguage.googleapis.com"},
	{Provider: "aws.bedrock", Prefix: "bedrock-runtime.", Suffix: ".amazonaws.com"},
}

// providerURLKeys are the attributes an HTTP client span carries its target
// in, most specific first: the stable semconv URL, the legacy one, then the
// bare host keys (current and legacy).
var providerURLKeys = []string{"url.full", "http.url", "server.address", "net.peer.name", "http.host", "url.domain"}

// ProviderHost returns the provider a host belongs to ("" when none).
// Case-insensitive; a port or a trailing dot is ignored.
func ProviderHost(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	if h == "" {
		return ""
	}
	for _, r := range providerHosts {
		if r.Exact != "" && h == r.Exact {
			return r.Provider
		}
		if r.Prefix != "" && strings.HasPrefix(h, r.Prefix) && strings.HasSuffix(h, r.Suffix) {
			return r.Provider
		}
	}
	return ""
}

// hostOf extracts the host of a URL or a bare host value without net/url
// (this package stays free of net*): scheme, userinfo, path, query and port
// are stripped.
func hostOf(v string) string {
	s := strings.TrimSpace(v)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// ProviderCall reports which model provider an HTTP client span called, from
// its URL or host attributes, else from a URL in the span name (Next.js
// names its fetch span `fetch POST https://host/path`). It returns "" for a
// span that is not such a call. The caller decides the span is not itself a
// model span (a mapper passes only spans it classified as a chain step, and
// never a server span); whether an instrumentation recorded the call is the
// read side's question (UninstrumentedProviderCalls), since the model span
// that wraps the request can arrive in a later export.
func ProviderCall(name string, a Attrs) string {
	for _, k := range providerURLKeys {
		if v := a.Str(k); v != "" {
			if p := ProviderHost(hostOf(v)); p != "" {
				return p
			}
		}
	}
	for _, f := range strings.Fields(name) {
		if strings.Contains(f, "://") {
			return ProviderHost(hostOf(f))
		}
	}
	return ""
}

// modelKinds is THE table of the canonical span kinds that count as a model
// call and so cover a provider call beneath them. The kind itself comes from
// the mappers' span-kind precedence (the gateway's and the machine's mapKind:
// an explicit kind wins over a model attribute, so a CHAIN span carrying
// llm.model_name is a chain step). The SDKs apply the same rule from their
// own tables (sdk/typescript/src/missedcalls.ts and
// sdk/python/superbased_sdk/_missedcalls.py, MODEL_SPAN_RULES).
var modelKinds = map[string]bool{
	"llm":       true,
	"embedding": true,
}

// IsModelKind reports whether a canonical span kind is a model call (the
// modelKinds table): the one "model span" rule the read sides apply.
func IsModelKind(kind string) bool { return modelKinds[kind] }

// IsToolKind reports whether a canonical span kind is a tool call.
func IsToolKind(kind string) bool { return kind == "tool" }

// CallSpan is the slice of a stored span UninstrumentedProviderCalls reads.
type CallSpan struct {
	SpanID, ParentSpanID string
	// Model is true for a span the read model counts as a model call
	// (IsModelKind of its kind).
	Model bool
	// ProviderCall is the stored ProviderCall value ("" when none).
	ProviderCall string
	// The fields below feed the missed-call hint (missedhint.go); a caller
	// that leaves them zero gets HintGeneric and no AI SDK finding.
	// Name is the span name; Scope its instrumentation scope name.
	Name, Scope string
	// Language is the resource's telemetry.sdk.language, "" when unknown.
	Language string
	// Tool is true for a tool span (IsToolKind); HasModel for a span that
	// carries a model name whatever its kind.
	Tool, HasModel bool
}

// UninstrumentedProviderCalls returns, by span id, the provider of each
// provider call no model span recorded: a span with ProviderCall set and no
// model span among its ancestors (an instrumented call's HTTP span is a child
// of its model span). Pure over the spans of one trace; a parent missing
// from the slice ends the walk, and a cycle is cut.
func UninstrumentedProviderCalls(spans []CallSpan) map[string]string {
	byID := make(map[string]CallSpan, len(spans))
	for _, s := range spans {
		byID[s.SpanID] = s
	}
	out := map[string]string{}
	for _, s := range spans {
		if s.ProviderCall == "" || s.Model {
			continue
		}
		covered := false
		seen := map[string]bool{s.SpanID: true}
		for p := s.ParentSpanID; p != "" && !seen[p]; {
			seen[p] = true
			ps, ok := byID[p]
			if !ok {
				break
			}
			if ps.Model {
				covered = true
				break
			}
			p = ps.ParentSpanID
		}
		if !covered {
			out[s.SpanID] = s.ProviderCall
		}
	}
	return out
}
