package genaiattr

import (
	"reflect"
	"testing"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
)

func strAttrs(kv ...string) Attrs {
	a := Attrs{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i]] = &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: kv[i+1]}}
	}
	return a
}

func TestProviderHost(t *testing.T) {
	cases := []struct{ host, want string }{
		{"api.openai.com", "openai"},
		{"API.OpenAI.com.", "openai"},
		{"api.openai.com:443", "openai"},
		{"api.anthropic.com", "anthropic"},
		{"generativelanguage.googleapis.com", "gcp.gemini"},
		{"bedrock-runtime.us-east-1.amazonaws.com", "aws.bedrock"},
		{"bedrock.us-east-1.amazonaws.com", ""}, // the control plane, not a model call
		{"openai.com", ""},
		{"api.openai.com.evil.example", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := ProviderHost(c.host); got != c.want {
			t.Errorf("ProviderHost(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

func TestProviderCall(t *testing.T) {
	cases := []struct {
		name  string
		span  string
		attrs Attrs
		want  string
	}{
		{"next fetch span name only", "fetch POST https://api.openai.com/v1/responses", Attrs{}, "openai"},
		{"stable url.full", "POST", strAttrs("url.full", "https://api.anthropic.com/v1/messages"), "anthropic"},
		{"legacy http.url", "POST", strAttrs("http.url", "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent"), "gcp.gemini"},
		{"server.address only", "POST", strAttrs("server.address", "bedrock-runtime.eu-west-1.amazonaws.com"), "aws.bedrock"},
		{"legacy net.peer.name", "HTTPS POST", strAttrs("net.peer.name", "api.openai.com"), "openai"},
		{"userinfo and port", "POST", strAttrs("url.full", "https://u:p@api.openai.com:443/v1/chat/completions?x=1"), "openai"},
		{"other host", "fetch GET https://example.com/", strAttrs("url.full", "https://example.com/"), ""},
		{"no url at all", "chain step", Attrs{}, ""},
		{"later key wins when first is not a provider", "POST", strAttrs("url.full", "https://proxy.local/v1", "server.address", "api.openai.com"), "openai"},
	}
	for _, c := range cases {
		if got := ProviderCall(c.span, c.attrs); got != c.want {
			t.Errorf("%s: ProviderCall = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestUninstrumentedProviderCalls(t *testing.T) {
	cases := []struct {
		name  string
		spans []CallSpan
		want  map[string]string
	}{
		{
			"bare fetch span (the Next.js incident)",
			[]CallSpan{{SpanID: "root"}, {SpanID: "f", ParentSpanID: "root", ProviderCall: "openai"}},
			map[string]string{"f": "openai"},
		},
		{
			"instrumented: the HTTP span sits under the model span",
			[]CallSpan{{SpanID: "llm", Model: true}, {SpanID: "f", ParentSpanID: "llm", ProviderCall: "openai"}},
			map[string]string{},
		},
		{
			"instrumented two levels up",
			[]CallSpan{{SpanID: "llm", Model: true}, {SpanID: "mid", ParentSpanID: "llm"}, {SpanID: "f", ParentSpanID: "mid", ProviderCall: "anthropic"}},
			map[string]string{},
		},
		{
			"a model span in a sibling branch does not cover it",
			[]CallSpan{{SpanID: "root"}, {SpanID: "llm", ParentSpanID: "root", Model: true}, {SpanID: "f", ParentSpanID: "root", ProviderCall: "openai"}},
			map[string]string{"f": "openai"},
		},
		{
			"parent not loaded yet",
			[]CallSpan{{SpanID: "f", ParentSpanID: "gone", ProviderCall: "openai"}},
			map[string]string{"f": "openai"},
		},
		{
			"a cycle ends the walk",
			[]CallSpan{{SpanID: "a", ParentSpanID: "b"}, {SpanID: "b", ParentSpanID: "a", ProviderCall: "openai"}},
			map[string]string{"b": "openai"},
		},
		{
			"a model span itself is never flagged",
			[]CallSpan{{SpanID: "x", Model: true, ProviderCall: "openai"}},
			map[string]string{},
		},
	}
	for _, c := range cases {
		if got := UninstrumentedProviderCalls(c.spans); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestIsModelKind pins the model-kind table: only llm and embedding cover a
// provider call. The kind comes from the mappers' precedence, so a CHAIN span
// that carries a model attribute is kind chain and covers nothing (the SDKs'
// MODEL_SPAN_RULES carry the same row).
func TestIsModelKind(t *testing.T) {
	cases := []struct {
		kind string
		want bool
	}{
		{"llm", true},
		{"embedding", true},
		{"chain", false}, // a CHAIN span with llm.model_name is mapped to chain
		{"tool", false},
		{"agent", false},
		{"retriever", false},
		{"", false},
		{"LLM", false}, // canonical kinds are lower case
	}
	for _, c := range cases {
		if got := IsModelKind(c.kind); got != c.want {
			t.Errorf("IsModelKind(%q) = %v, want %v", c.kind, got, c.want)
		}
	}
	// A provider call under a CHAIN span with a model attribute is still
	// uninstrumented: the chain span is no model span.
	got := UninstrumentedProviderCalls([]CallSpan{
		{SpanID: "chain", Model: IsModelKind("chain")},
		{SpanID: "fetch", ParentSpanID: "chain", ProviderCall: "openai"},
	})
	if got["fetch"] != "openai" {
		t.Errorf("fetch under a chain span: %v, want openai", got)
	}
}
