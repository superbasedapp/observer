package platformcontract

import (
	"errors"
	"math"
	"testing"
)

func p[T any](v T) *T { return &v }

// TestAssistantRowRules: one case per assistantRules row, plus reason and
// author, and the good rows staff write (a kill switch, a cap change).
func TestAssistantRowRules(t *testing.T) {
	t.Parallel()
	base := func(a AssistantAvailability) AvailabilityBody {
		if a.Reason == "" {
			a.Reason = "R-FB-4 rollout"
		}
		if a.Author == "" {
			a.Author = "staff:00000000-0000-4000-8000-000000000001"
		}
		return AvailabilityBody{IssuedAt: "2026-12-01T00:00:00Z", Assistant: &a}
	}
	good := []AssistantAvailability{
		{Enabled: p(false)},
		{QuestionsPerMonth: p(int64(0))},
		{
			Effort: p("high"), DefaultAgent: p("pi"), QuestionsPerMonth: p(int64(20)),
			OrgDailyUSD: p(0.5), GlobalDailyUSD: p(20.0), TurnsInFlight: p(int64(1)), MaxOutputTokens: p(int64(4096)), MaxRounds: p(8),
		},
		{Provider: p("anthropic"), Model: p("claude-haiku-5-5"), Harness: p("pi")},
		{Provider: p("openrouter"), Model: p("anthropic/claude-sonnet-5-5:beta")},
		{Model: p("claude-sonnet-5-5")},
		{Harness: p("codex"), DefaultAgent: p("codex")},
	}
	for i, a := range good {
		if err := base(a).Validate(); err != nil {
			t.Errorf("good row %d: %v", i, err)
		}
	}
	bad := []struct {
		a     AssistantAvailability
		field string
	}{
		{AssistantAvailability{Enabled: p(false), Reason: " "}, "assistant.reason"},
		{AssistantAvailability{Effort: p("extreme")}, "assistant.effort"},
		{AssistantAvailability{DefaultAgent: p("")}, "assistant.default_agent"},
		{AssistantAvailability{Harness: p("claude code")}, "assistant.harness"},
		{AssistantAvailability{Harness: p("pi"), DefaultAgent: p("codex")}, "assistant.harness"},
		{AssistantAvailability{Provider: p("Open Router"), Model: p("x")}, "assistant.provider"},
		{AssistantAvailability{Model: p("gpt 5")}, "assistant.model"},
		{AssistantAvailability{Provider: p("anthropic")}, "assistant.model"},
		{AssistantAvailability{QuestionsPerMonth: p(int64(-1))}, "assistant.questions_per_month"},
		{AssistantAvailability{OrgDailyUSD: p(math.NaN())}, "assistant.org_daily_usd"},
		{AssistantAvailability{GlobalDailyUSD: p(-1.0)}, "assistant.global_daily_usd"},
		{AssistantAvailability{OrgDailyUSD: p(5.0), GlobalDailyUSD: p(1.0)}, "assistant.org_daily_usd"},
		{AssistantAvailability{TurnsInFlight: p(int64(0))}, "assistant.turns_in_flight"},
		{AssistantAvailability{MaxOutputTokens: p(int64(200_000))}, "assistant.max_output_tokens"},
		{AssistantAvailability{MaxRounds: p(0)}, "assistant.max_rounds"},
		{AssistantAvailability{}, "assistant"},
	}
	for _, tc := range bad {
		err := base(tc.a).Validate()
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Field != tc.field {
			t.Errorf("row %+v: %v, want field %s", tc.a, err, tc.field)
		}
	}
}

// TestBodyWithoutAssistantIsUnchanged: a body without the section validates
// as before (the section is optional).
func TestBodyWithoutAssistantIsUnchanged(t *testing.T) {
	t.Parallel()
	if err := (AvailabilityBody{IssuedAt: "2026-12-01T00:00:00Z"}).Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestAssistantHarnessChoice: Harness wins, DefaultAgent is the older name.
func TestAssistantHarnessChoice(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a    AssistantAvailability
		want string
	}{
		{AssistantAvailability{Harness: p("codex"), DefaultAgent: p("pi")}, "codex"},
		{AssistantAvailability{DefaultAgent: p("pi")}, "pi"},
		{AssistantAvailability{}, ""},
	}
	for _, tc := range cases {
		got := ""
		if h := tc.a.HarnessChoice(); h != nil {
			got = *h
		}
		if got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.a, got, tc.want)
		}
	}
}

// TestAssistantReportValidate: a reason exactly when not usable, known
// reasons only, ids of the right shape.
func TestAssistantReportValidate(t *testing.T) {
	t.Parallel()
	good := AssistantReport{
		EnvelopeVersion: 4, ConfigEnabled: true, InForceUsable: true,
		InForce:   AssistantChoice{Enabled: true, Provider: "anthropic", Model: "claude-haiku-5-5", Effort: "high", Harness: "pi"},
		Providers: []AssistantProviderStatus{{ID: "anthropic", Kind: "anthropic", Usable: true}, {ID: "openrouter", Kind: "openrouter", Reason: ReasonNoKey}},
		Harnesses: []AssistantHarnessStatus{{ID: "pi", Usable: true}, {ID: "codex", Reason: ReasonNotServed}},
	}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(r *AssistantReport){
		func(r *AssistantReport) { r.EnvelopeVersion = -1 },
		func(r *AssistantReport) { r.InForceReason = ReasonNoKey },
		func(r *AssistantReport) { r.InForceUsable = false },
		func(r *AssistantReport) { r.Providers[1].Reason = "because" },
		func(r *AssistantReport) { r.Providers[0].ID = "Bad Id" },
		func(r *AssistantReport) { r.Harnesses[0].Reason = ReasonNotServed },
		func(r *AssistantReport) { r.Harnesses[1].ID = "" },
	}
	for i, mut := range bad {
		r := good
		r.Providers = append([]AssistantProviderStatus(nil), good.Providers...)
		r.Harnesses = append([]AssistantHarnessStatus(nil), good.Harnesses...)
		mut(&r)
		if err := r.Validate(); !IsValidation(err) {
			t.Errorf("bad report %d: %v, want a validation error", i, err)
		}
	}
}

// TestAssistantProbeShapes: the probe's request and answer.
func TestAssistantProbeShapes(t *testing.T) {
	t.Parallel()
	if err := (AssistantProbeRequest{Provider: "groq", Model: "llama-3.3-70b-versatile"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (AssistantProbeRequest{Provider: "groq", Model: ""}).Validate(); !IsValidation(err) {
		t.Errorf("empty model: %v", err)
	}
	if err := (AssistantProbeResponse{Provider: "groq", Model: "m", Served: true}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (AssistantProbeResponse{Provider: "groq", Model: "m", Reason: ReasonModelNotServed}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (AssistantProbeResponse{Provider: "groq", Model: "m"}).Validate(); !IsValidation(err) {
		t.Errorf("not served, no reason: %v", err)
	}
}
