package genaiattr

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

// One case per hintRules row (in table order), each the first row to match.
func TestMissedCallHintRows(t *testing.T) {
	cases := []struct {
		row  string
		f    HintFacts
		want string
	}{
		{"python language", HintFacts{Language: "Python", CallScope: "next.js", TraceScopes: []string{"ai"}}, HintPython},
		{"python call scope", HintFacts{CallScope: "opentelemetry.instrumentation.httpx", TraceScopes: []string{"ai"}}, HintPython},
		// The operator report: a Next.js app on the Vercel AI SDK.
		{"ai sdk in trace", HintFacts{CallScope: "next.js", TraceScopes: []string{"next.js", "ai"}}, HintVercelAISDK},
		{"node language", HintFacts{Language: "nodejs", CallScope: "custom"}, HintNodeJS},
		{"node call scope", HintFacts{CallScope: "next.js", TraceScopes: []string{"next.js"}}, HintNodeJS},
		{"python trace scope", HintFacts{CallScope: "custom", TraceScopes: []string{"custom", "openinference.instrumentation.langchain"}}, HintPython},
		{"node trace scope", HintFacts{CallScope: "custom", TraceScopes: []string{"custom", "@opentelemetry/instrumentation-http"}}, HintNodeJS},
		{"fallback", HintFacts{CallScope: "go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"}, HintGeneric},
	}
	if len(cases) != len(hintRules) {
		t.Fatalf("%d cases for %d rows: one case per row", len(cases), len(hintRules))
	}
	for i, c := range cases {
		if hintRules[i].Name != c.row {
			t.Fatalf("case %d is for row %q, table row is %q", i, c.row, hintRules[i].Name)
		}
		if got := MissedCallHint(c.f); got != c.want {
			t.Errorf("%s: MissedCallHint = %q, want %q", c.row, got, c.want)
		}
	}
}

func TestMissedCallHintOlderRowIsGeneric(t *testing.T) {
	if got := MissedCallHint(HintFacts{}); got != HintGeneric {
		t.Fatalf("no scope, no language = %q, want %q", got, HintGeneric)
	}
}

func TestUninstrumentedHints(t *testing.T) {
	spans := []CallSpan{
		{SpanID: "route", Scope: "next.js"},
		{SpanID: "agent", ParentSpanID: "route", Scope: "ai", Name: "ai.generateText"},
		{SpanID: "f", ParentSpanID: "route", Scope: "next.js", ProviderCall: "openai"},
		{SpanID: "g", ParentSpanID: "route", ProviderCall: "anthropic"},
	}
	missed := UninstrumentedProviderCalls(spans)
	got := UninstrumentedHints(spans, missed)
	want := map[string]string{"f": HintVercelAISDK, "g": HintVercelAISDK}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UninstrumentedHints = %v, want %v", got, want)
	}
	if got := UninstrumentedHints(spans, nil); len(got) != 0 {
		t.Fatalf("no missed call, hints %v", got)
	}
}

func TestUnrecordedAISDKCalls(t *testing.T) {
	cases := []struct {
		name  string
		spans []CallSpan
		want  map[string]bool
	}{
		{
			"recorded: the v7 chat span sits under invoke_agent",
			[]CallSpan{
				{SpanID: "a", Scope: "ai", Name: "invoke_agent"},
				{SpanID: "s", ParentSpanID: "a", Scope: "ai", Name: "step"},
				{SpanID: "c", ParentSpanID: "s", Scope: "ai", Name: "chat gpt-4o", Model: true, HasModel: true},
			},
			map[string]bool{},
		},
		{
			"recorded: the legacy doGenerate span carries the model (chain kind)",
			[]CallSpan{
				{SpanID: "g", Scope: "ai", Name: "ai.generateText"},
				{SpanID: "d", ParentSpanID: "g", Scope: "ai", Name: "ai.generateText.doGenerate", HasModel: true},
			},
			map[string]bool{},
		},
		{
			"unrecorded: no model anywhere under the call, the topmost span only",
			[]CallSpan{
				{SpanID: "route", Scope: "next.js"},
				{SpanID: "a", ParentSpanID: "route", Scope: "ai", Name: "invoke_agent"},
				{SpanID: "s", ParentSpanID: "a", Scope: "ai", Name: "step"},
			},
			map[string]bool{"a": true},
		},
		{
			"tool and embedding spans are not model calls",
			[]CallSpan{
				{SpanID: "t", Scope: "ai", Name: "execute_tool weather", Tool: true},
				{SpanID: "lt", Scope: "ai", Name: "ai.toolCall"},
				{SpanID: "e", Scope: "ai", Name: "ai.embedMany"},
			},
			map[string]bool{},
		},
		{
			"no AI SDK span: nothing",
			[]CallSpan{{SpanID: "x", Scope: "next.js"}},
			map[string]bool{},
		},
		{
			"a cycle is cut",
			[]CallSpan{
				{SpanID: "a", ParentSpanID: "b", Scope: "ai", Name: "invoke_agent"},
				{SpanID: "b", ParentSpanID: "a", Scope: "next.js"},
			},
			map[string]bool{"a": true},
		},
	}
	for _, c := range cases {
		if got := UnrecordedAISDKCalls(c.spans); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: UnrecordedAISDKCalls = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestUnrecordedAISDKCallsIsLinearOnADeepTrace pins the v1.49.0 review fix:
// the check runs on a trace detail request, and it used to walk the subtree
// below every ancestor of every candidate span (cubic on a deep trace). A
// spine of n `ai` spans, each with a model child (so every spine span is
// covered) and a model-less `ai` leaf (a candidate whose ancestors are all
// covered), finds every leaf, and well inside the deadline.
func TestUnrecordedAISDKCallsIsLinearOnADeepTrace(t *testing.T) {
	const n = 2000
	spans := make([]CallSpan, 0, 3*n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("s%d", i)
		parent := ""
		if i > 0 {
			parent = fmt.Sprintf("s%d", i-1)
		}
		spans = append(spans,
			CallSpan{SpanID: id, ParentSpanID: parent, Scope: AISDKScope, Name: "step"},
			CallSpan{SpanID: id + "m", ParentSpanID: id, Scope: AISDKScope, Name: "chat", Model: true, HasModel: true},
			CallSpan{SpanID: id + "l", ParentSpanID: id, Scope: AISDKScope, Name: "invoke_agent"},
		)
	}
	done := make(chan map[string]bool, 1)
	go func() { done <- UnrecordedAISDKCalls(spans) }()
	select {
	case got := <-done:
		if len(got) != n || !got["s0l"] || !got[fmt.Sprintf("s%dl", n-1)] || got["s0"] {
			t.Fatalf("found %d unrecorded calls (s0l=%v), want the %d leaves only", len(got), got["s0l"], n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UnrecordedAISDKCalls took over 5s on a 6000-span trace")
	}
}
