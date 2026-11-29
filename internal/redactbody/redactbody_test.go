package redactbody

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/promptturn"
)

// planFor is a plan over body with one edit per (tool, index, spans).
func planFor(shape promptturn.Shape, scope promptturn.AdmissionScope, body string, edits ...Edit) Plan {
	return Plan{Shape: shape, Scope: scope, BodyDigest: Digest([]byte(body)), Edits: edits}
}

// span is the span of needle's first occurrence in text, replaced by repl.
func span(t *testing.T, text, needle, repl string) Span {
	t.Helper()
	i := strings.Index(text, needle)
	if i < 0 {
		t.Fatalf("%q not in %q", needle, text)
	}
	return Span{Start: i, End: i + len(needle), Replacement: repl}
}

func viewOf(shape promptturn.Shape, scope promptturn.AdmissionScope, body []byte) promptturn.Admission {
	return promptturn.AdmissionView(shape, body, scope)
}

// TestApplyRewritesOnlyTheJudgedText is the rewrite rule table: each row is a
// body, the view text edited, and the view the rewritten body must read as.
func TestApplyRewritesOnlyTheJudgedText(t *testing.T) {
	const red = "[REDACTED:email]"
	cases := []struct {
		name  string
		shape promptturn.Shape
		scope promptturn.AdmissionScope
		body  string
		tool  bool
		index int
		// needle is the text replaced in the edited view text.
		needle string
		// wantUnits / wantTools are the rewritten body's view.
		wantUnits []string
		wantTools []string
		// keep is a substring the rewritten body must still carry (an
		// earlier copy the scope does not read, a system prompt).
		keep string
	}{
		{
			name: "chat string content", shape: promptturn.ShapeOpenAIChat, scope: promptturn.AdmissionLastTurn,
			body:      `{"model":"m","messages":[{"role":"system","content":"be kind"},{"role":"user","content":"mail me at a@b.example now"}]}`,
			needle:    "a@b.example",
			wantUnits: []string{"mail me at " + red + " now"},
			keep:      `"be kind"`,
		},
		{
			name: "anthropic unit joined from two text blocks", shape: promptturn.ShapeAnthropicMessages, scope: promptturn.AdmissionLastTurn,
			body:      `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"first part"},{"type":"text","text":"second a@b.example part"}]}]}`,
			needle:    "a@b.example",
			wantUnits: []string{"first part\nsecond " + red + " part"},
			keep:      `"first part"`,
		},
		{
			name: "last turn takes the latest copy", shape: promptturn.ShapeOpenAIChat, scope: promptturn.AdmissionLastTurn,
			body: `{"model":"m","messages":[{"role":"user","content":"a@b.example"},{"role":"assistant","content":"ok"},` +
				`{"role":"user","content":"a@b.example"}]}`,
			needle:    "a@b.example",
			wantUnits: []string{red},
			keep:      `{"role":"user","content":"a@b.example"},{"role":"assistant"`,
		},
		{
			name: "conversation scope edits the named unit", shape: promptturn.ShapeOpenAIChat, scope: promptturn.AdmissionConversation,
			body: `{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},` +
				`{"role":"user","content":"x a@b.example y"}]}`,
			index:     1,
			needle:    "a@b.example",
			wantUnits: []string{"hello", "x " + red + " y"},
		},
		{
			name: "escaped characters survive", shape: promptturn.ShapeOpenAIChat, scope: promptturn.AdmissionLastTurn,
			body:      `{"model":"m","messages":[{"role":"user","content":"café \"q\" <b> a@b.example"}]}`,
			needle:    "a@b.example",
			wantUnits: []string{`café "q" <b> ` + red},
		},
		{
			name: "tool result in the last turn", shape: promptturn.ShapeAnthropicMessages, scope: promptturn.AdmissionLastTurn,
			body: `{"model":"m","messages":[{"role":"user","content":"look it up"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"f","input":{}}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"owner a@b.example"}]}]}`,
			tool: true, needle: "a@b.example",
			wantUnits: []string{"look it up"},
			wantTools: []string{"owner " + red},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			view := viewOf(c.shape, c.scope, []byte(c.body))
			texts := view.Units
			if c.tool {
				texts = view.ToolResults
			}
			plan := planFor(c.shape, c.scope, c.body, Edit{Tool: c.tool, Index: c.index, Spans: []Span{span(t, texts[c.index], c.needle, red)}})
			out, err := Apply(plan, []byte(c.body))
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if !json.Valid(out) {
				t.Fatalf("rewritten body is not JSON: %s", out)
			}
			got := viewOf(c.shape, c.scope, out)
			if strings.Join(got.Units, "|") != strings.Join(c.wantUnits, "|") {
				t.Errorf("units = %q, want %q", got.Units, c.wantUnits)
			}
			if c.wantTools != nil && strings.Join(got.ToolResults, "|") != strings.Join(c.wantTools, "|") {
				t.Errorf("tool results = %q, want %q", got.ToolResults, c.wantTools)
			}
			if c.keep != "" && !strings.Contains(string(out), c.keep) {
				t.Errorf("body lost %s: %s", c.keep, out)
			}
			if !strings.Contains(string(out), `"model":"m"`) {
				t.Errorf("body lost its other fields: %s", out)
			}
		})
	}
}

// TestApplyFailsClosed is the refusal table: each row is a plan Apply must
// refuse rather than forward a body it could not redact exactly.
func TestApplyFailsClosed(t *testing.T) {
	chat := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"ab"},{"type":"text","text":"cd"}]}]}`
	gemini := `{"contents":[{"role":"user","parts":[{"text":"q"}]},{"role":"model","parts":[{"functionCall":{"name":"f","args":{}}}]},` +
		`{"role":"function","parts":[{"functionResponse":{"name":"f","response":{"owner":"a@b.example"}}}]}]}`
	cases := []struct {
		name string
		plan Plan
		body string
		want error
	}{
		{
			name: "body changed since admission",
			plan: Plan{Shape: promptturn.ShapeOpenAIChat, BodyDigest: Digest([]byte("other")), Edits: []Edit{{Spans: []Span{{0, 1, "x"}}}}},
			body: chat, want: ErrBodyChanged,
		},
		{
			name: "span crosses two parts",
			plan: planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionLastTurn, chat, Edit{Spans: []Span{{1, 4, "[R]"}}}),
			body: chat, want: ErrUnmappable,
		},
		{
			name: "edit names no unit",
			plan: planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionLastTurn, chat, Edit{Index: 3, Spans: []Span{{0, 1, "x"}}}),
			body: chat, want: ErrInvalidPlan,
		},
		{
			name: "span out of range",
			plan: planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionLastTurn, chat, Edit{Spans: []Span{{0, 99, "x"}}}),
			body: chat, want: ErrInvalidPlan,
		},
		{
			name: "overlapping spans",
			plan: planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionLastTurn, chat, Edit{Spans: []Span{{0, 2, "x"}, {1, 2, "y"}}}),
			body: chat, want: ErrInvalidPlan,
		},
		{
			name: "a tool result that is raw JSON",
			plan: func() Plan {
				v := viewOf(promptturn.ShapeGemini, promptturn.AdmissionLastTurn, []byte(gemini))
				i := strings.Index(v.ToolResults[0], "a@b.example")
				return planFor(promptturn.ShapeGemini, promptturn.AdmissionLastTurn, gemini, Edit{Tool: true, Spans: []Span{{i, i + 11, "[R]"}}})
			}(),
			body: gemini, want: ErrUnmappable,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := Apply(c.plan, []byte(c.body))
			if !errors.Is(err, c.want) || out != nil {
				t.Fatalf("Apply = %s, %v; want nil, %v", out, err, c.want)
			}
		})
	}
}

// TestApplyEmptyPlanKeepsTheBody: a plan with no edits is a no-op.
func TestApplyEmptyPlanKeepsTheBody(t *testing.T) {
	body := []byte(`{"messages":[]}`)
	out, err := Apply(Plan{}, body)
	if err != nil || string(out) != string(body) {
		t.Fatalf("Apply = %s, %v", out, err)
	}
}

// TestApplyDuplicateUnitsEachRewritten: two identical units under the
// conversation scope, both edited, are rewritten in their own values.
func TestApplyDuplicateUnitsEachRewritten(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"a@b.example"},{"role":"assistant","content":"ok"},{"role":"user","content":"a@b.example"}]}`
	sp := []Span{{0, 11, "[R]"}}
	plan := planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionConversation, body, Edit{Index: 0, Spans: sp}, Edit{Index: 1, Spans: sp})
	out, err := Apply(plan, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "a@b.example") {
		t.Fatalf("a copy was left: %s", out)
	}
	// Only one of the two edited: the verification refuses, never a partial.
	plan = planFor(promptturn.ShapeOpenAIChat, promptturn.AdmissionConversation, body, Edit{Index: 1, Spans: sp})
	out, err = Apply(plan, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got := viewOf(promptturn.ShapeOpenAIChat, promptturn.AdmissionConversation, out).Units; got[0] != "a@b.example" || got[1] != "[R]" {
		t.Fatalf("units = %q", got)
	}
}
