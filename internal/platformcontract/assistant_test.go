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
