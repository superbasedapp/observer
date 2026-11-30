package entitlements

import (
	"fmt"
	"testing"
	"time"
)

// TestAssistantCatalogRows pins the free setup assistant's packaging (wave
// 4, rulings R-FB-3 and R-FB-4), read the way the platform assistant's meter
// reads it (Evaluate, then Has and Cap):
//
//   - personal_free v4 (the personal floor) sells org.assistant with 20
//     questions a month on the platform's model;
//   - every earlier personal document, and Personal Pro v3, composes with
//     that floor and holds the same allowance;
//   - Team and Business sell org.assistant with no questions cap: the
//     assistant there runs on the org's own provider only (the cap is not
//     in their kind's vocabulary at all).
func TestAssistantCatalogRows(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	cases := []struct {
		plan      string
		version   int
		has       bool
		questions int64
		set       bool
	}{
		{plan: "personal_free", version: 4, has: true, questions: PersonalFreeAssistantQuestions, set: true},
		{plan: "personal_free", version: 3, has: true, questions: PersonalFreeAssistantQuestions, set: true},
		{plan: "personal_free", version: 1, has: true, questions: PersonalFreeAssistantQuestions, set: true},
		{plan: "personal_pro", version: 3, has: true, questions: PersonalFreeAssistantQuestions, set: true},
		{plan: "team", version: 1, has: true},
		{plan: "business", version: 3, has: true},
		{plan: "team_lapsed", version: 2, has: false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_v%d", tc.plan, tc.version), func(t *testing.T) {
			t.Parallel()
			b, ok := Plan(tc.plan, tc.version)
			if !ok {
				t.Fatalf("no catalog plan %s v%d", tc.plan, tc.version)
			}
			d := mustDoc(t, b, "org-a")
			e := Evaluate(b.Kind, &d, now)
			if got := e.Has(CapabilityAssistant); got != tc.has {
				t.Fatalf("Has(%s) = %v, want %v", CapabilityAssistant, got, tc.has)
			}
			q := e.Cap(CapAssistantQuestionsMonthly)
			if q.Set != tc.set || q.Unlimited || q.N != tc.questions {
				t.Fatalf("questions = %+v, want %d set=%v", q, tc.questions, tc.set)
			}
		})
	}
	if PersonalFreeAssistantQuestions != 20 {
		t.Fatalf("Personal Free's questions = %d, want 20 (R-FB-4)", PersonalFreeAssistantQuestions)
	}
	if floor, ok := Floor(KindPersonal); !ok || floor.Plan.Name != "personal_free" || floor.Plan.Version != 4 {
		t.Fatalf("personal floor = %+v, want personal_free v4", floor.Plan)
	}
}
