package genaiattr

import "strings"

// What to tell the developer about a model call the instrumentation missed
// (decision L-455 follow-up). UninstrumentedProviderCalls says THAT a call was
// missed; the fix depends on how the app makes model calls, and the read side
// used to give every app the `openai`-package advice, including a Next.js app
// on the Vercel AI SDK. MissedCallHint picks the advice from what the stored
// spans already say: the instrumentation scope of the HTTP span and of the
// rest of the trace (Next.js names its tracer `next.js`, the AI SDK `ai`,
// Python's OTel HTTP instrumentations `opentelemetry.instrumentation.*`), and
// the resource's telemetry.sdk.language when the caller has it. It is a
// closed vocabulary the UI keys its copy on; an older row with no scope reads
// HintGeneric, today's advice.

// The uninstrumented_hint vocabulary.
const (
	// HintVercelAISDK: the trace carries the Vercel AI SDK's own spans
	// (scope `ai`), so the call went through the AI SDK.
	HintVercelAISDK = "vercel_ai_sdk"
	// HintNodeJS: a Node.js app (Next.js or plain Node) with no AI SDK span.
	HintNodeJS = "nodejs"
	// HintPython: a Python app.
	HintPython = "python"
	// HintGeneric: nothing says which; the provider-package advice.
	HintGeneric = "generic"
)

// AISDKScope is the instrumentation scope name the Vercel AI SDK's tracer
// uses (the SDK's `vercel-ai` target registers `provider.getTracer("ai")`,
// and the AI SDK's own experimental_telemetry tracer has the same name).
const AISDKScope = "ai"

// HintFacts is what MissedCallHint reads for one missed call.
type HintFacts struct {
	// CallScope is the instrumentation scope of the HTTP client span.
	CallScope string
	// TraceScopes are the scopes of every span of the trace (the call's own
	// included); order does not matter.
	TraceScopes []string
	// Language is the resource's telemetry.sdk.language ("" when unknown;
	// the read sides do not store it today).
	Language string
}

// hintRule is one row of the hint table: the first row whose Match holds
// decides.
type hintRule struct {
	Name  string // the row, for tests and docs
	Hint  string
	Match func(HintFacts) bool
}

// pythonScopePrefixes / nodeScopePrefixes name the instrumentation scopes
// that say which runtime made the HTTP call. Python's OTel contrib and
// OpenInference packages are dotted module paths; Node's are npm package
// names, plus Next.js's own tracer.
var (
	pythonScopePrefixes = []string{"opentelemetry.instrumentation.", "openinference.instrumentation.", "superbased_sdk"}
	nodeScopePrefixes   = []string{"next.js", "@opentelemetry/", "@arizeai/", "@vercel/otel", "@traceloop/", "@superbased/"}
)

// hintRules is THE ordered table, walked top-down. The call's own runtime
// wins over the rest of the trace (a trace can cross services), and an AI SDK
// span in the trace wins over a bare Node.js signal.
var hintRules = []hintRule{
	{"python language", HintPython, func(f HintFacts) bool { return languageIs(f.Language, "python") }},
	{"python call scope", HintPython, func(f HintFacts) bool { return hasPrefix(f.CallScope, pythonScopePrefixes) }},
	{"ai sdk in trace", HintVercelAISDK, func(f HintFacts) bool { return anyScope(f.TraceScopes, func(s string) bool { return s == AISDKScope }) }},
	{"node language", HintNodeJS, func(f HintFacts) bool { return languageIs(f.Language, "nodejs", "webjs") }},
	{"node call scope", HintNodeJS, func(f HintFacts) bool { return hasPrefix(f.CallScope, nodeScopePrefixes) }},
	{"python trace scope", HintPython, func(f HintFacts) bool {
		return anyScope(f.TraceScopes, func(s string) bool { return hasPrefix(s, pythonScopePrefixes) })
	}},
	{"node trace scope", HintNodeJS, func(f HintFacts) bool {
		return anyScope(f.TraceScopes, func(s string) bool { return hasPrefix(s, nodeScopePrefixes) })
	}},
	{"fallback", HintGeneric, func(HintFacts) bool { return true }},
}

// MissedCallHint returns the hint for one missed call (always one of the
// Hint* values).
func MissedCallHint(f HintFacts) string {
	for _, r := range hintRules {
		if r.Match(f) {
			return r.Hint
		}
	}
	return HintGeneric
}

func languageIs(lang string, want ...string) bool {
	l := strings.ToLower(strings.TrimSpace(lang))
	for _, w := range want {
		if l == w {
			return true
		}
	}
	return false
}

func hasPrefix(scope string, prefixes []string) bool {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "" {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func anyScope(scopes []string, f func(string) bool) bool {
	for _, s := range scopes {
		if f(strings.ToLower(strings.TrimSpace(s))) {
			return true
		}
	}
	return false
}

// UninstrumentedHints returns, by span id, the hint for each span in missed
// (UninstrumentedProviderCalls' result), from the scopes of the trace's
// spans. Pure over one trace.
func UninstrumentedHints(spans []CallSpan, missed map[string]string) map[string]string {
	out := map[string]string{}
	if len(missed) == 0 {
		return out
	}
	scopes := make([]string, 0, len(spans))
	for _, s := range spans {
		if s.Scope != "" {
			scopes = append(scopes, s.Scope)
		}
	}
	for _, s := range spans {
		if _, ok := missed[s.SpanID]; !ok {
			continue
		}
		out[s.SpanID] = MissedCallHint(HintFacts{CallScope: s.Scope, TraceScopes: scopes, Language: s.Language})
	}
	return out
}

// aiSDKNonModelNames are the AI SDK span names that are no model call of
// their own (the legacy tool span, and the legacy embedding operations whose
// model id sits in ai.model.id, which no model key reads): a span of scope
// `ai` with one of these name prefixes is never an unrecorded call.
var aiSDKNonModelNames = []string{"ai.toolCall", "ai.embed"}

// UnrecordedAISDKCalls returns the span ids of Vercel AI SDK calls recorded
// with no model: a span of scope `ai` that is no model or tool span, carries
// no model, and has no model span (or span with a model) beneath it. That is
// the AI SDK's operation span for a call whose telemetry was not turned on
// (or whose model span never arrived). Only the topmost such span of a call
// is returned, so one call reads once. Pure over one trace; a cycle is cut.
//
// It runs on a request path (a trace's detail), so it is linear in the
// spans plus the ancestor walks: which spans have a model beneath them is
// computed once for the trace (coveredSpans), and each span's candidacy once
// (memoised), instead of a subtree walk per span per ancestor.
func UnrecordedAISDKCalls(spans []CallSpan) map[string]bool {
	out := map[string]bool{}
	byID := map[string]int{}
	hasAI := false
	for i, s := range spans {
		byID[s.SpanID] = i
		hasAI = hasAI || s.Scope == AISDKScope
	}
	if !hasAI {
		return out
	}
	covered := coveredSpans(spans, byID)
	memo := make(map[string]bool, len(spans))
	candidate := func(s CallSpan) bool {
		if v, ok := memo[s.SpanID]; ok {
			return v
		}
		v := s.Scope == AISDKScope && !s.Model && !s.Tool && !s.HasModel && !covered[s.SpanID]
		for _, p := range aiSDKNonModelNames {
			if v && strings.HasPrefix(s.Name, p) {
				v = false
			}
		}
		memo[s.SpanID] = v
		return v
	}
	for _, s := range spans {
		if !candidate(s) {
			continue
		}
		// The topmost: an ancestor that is itself a candidate reads for both.
		top := true
		seen := map[string]bool{s.SpanID: true}
		for p := s.ParentSpanID; p != "" && !seen[p]; {
			seen[p] = true
			i, ok := byID[p]
			if !ok {
				break
			}
			if candidate(spans[i]) {
				top = false
				break
			}
			p = spans[i].ParentSpanID
		}
		if top {
			out[s.SpanID] = true
		}
	}
	return out
}

// coveredSpans returns the ids of the spans with a model span, or a span
// carrying a model, beneath them: every ancestor of such a span. One upward
// walk per model span, each stopping at an ancestor already marked, so the
// whole trace costs one pass. A cycle stops the walk where it closes.
func coveredSpans(spans []CallSpan, byID map[string]int) map[string]bool {
	covered := map[string]bool{}
	for _, s := range spans {
		if !s.Model && !s.HasModel {
			continue
		}
		for p := s.ParentSpanID; p != "" && !covered[p]; {
			covered[p] = true
			i, ok := byID[p]
			if !ok {
				break
			}
			p = spans[i].ParentSpanID
		}
	}
	return covered
}
