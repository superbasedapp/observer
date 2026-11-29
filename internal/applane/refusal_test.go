package applane

import (
	"strings"
	"testing"
)

// TestLaneRefusalAuditRow pins what a lane refusal's audit row says: the
// criterion is app_lane.<code>, the excerpt names the lane, code, status and
// model, a hostile code or model is normalized and bounded, and nothing else
// (no body, no key) has a place in it.
func TestLaneRefusalAuditRow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, lane, code, model, service string
		status                           int
		wantCriterion                    string
		wantIn, wantOut                  []string
	}{
		{
			"model list", "openai", "model_not_allowed", "gpt-4o", "support-bot", 403, "app_lane.model_not_allowed",
			[]string{`app lane "openai"`, "model_not_allowed", "HTTP 403", `model "gpt-4o"`, `service "support-bot"`},
			nil,
		},
		{
			"budget", "anthropic", "budget_exceeded", "claude-haiku-5-5", "", 402, "app_lane.budget_exceeded",
			[]string{"budget_exceeded", "HTTP 402"},
			[]string{"service"},
		},
		{
			"exposed listener, no model yet", "openai", "app_lane_not_loopback", "", "", 403, "app_lane.app_lane_not_loopback",
			[]string{"app_lane_not_loopback"},
			[]string{"model"},
		},
		{"empty code", "x", "", "", "", 0, "app_lane.refused", []string{"refused"}, []string{"HTTP"}},
		{
			"hostile code and model", "x", "Budget-Exceeded\n<script>", "m\x00\n" + strings.Repeat("a", 400), "", 402, "app_lane.budgetexceededscript",
			nil,
			[]string{"\n", "\x00", strings.Repeat("a", 129)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := AuditRefusal(tc.lane, tc.code, tc.model, tc.service, tc.status)
			if got.Criterion != tc.wantCriterion {
				t.Fatalf("criterion = %q, want %q", got.Criterion, tc.wantCriterion)
			}
			for _, s := range tc.wantIn {
				if !strings.Contains(got.Excerpt, s) {
					t.Errorf("excerpt %q lacks %q", got.Excerpt, s)
				}
			}
			for _, s := range tc.wantOut {
				if strings.Contains(got.Excerpt, s) {
					t.Errorf("excerpt %q carries %q", got.Excerpt, s)
				}
			}
		})
	}
}
