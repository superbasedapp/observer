package guard

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestBlockLinesWithoutDashboard pins the headless half of the block texts
// (headless plan phase 1): in a binary without the node dashboard the
// Security page reads as hidden whatever governance says, and no block line
// sends the developer to a dashboard page; each names the CLI step instead.
func TestBlockLinesWithoutDashboard(t *testing.T) {
	t.Cleanup(func() { policy.SetDashboardInBuild(true) })
	policy.SetDashboardInBuild(false)

	var g Guard
	g.SetApprovalPageHidden(func() bool { return false })
	if !g.approvalPageIsHidden() {
		t.Fatal("headless: the Security page reads as shown")
	}

	ask := func(rule string, overridable bool) ActionVerdict {
		return ActionVerdict{
			Kind:               policy.KindFileAccess,
			Verdict:            policy.Verdict{Decision: policy.DecisionAsk, RuleID: rule, Reason: "sensitive path."},
			Overridable:        overridable,
			ApprovalPageHidden: g.approvalPageIsHidden(),
		}
	}
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"confirm, session", ConfirmBlockLine(ask("R-110", false), "s-1"), "observer guard approve R-110 --session s-1"},
		{"confirm, no session", ConfirmBlockLine(ask("R-110", false), ""), "observer guard approve R-110 --global --ttl 15m"},
		{"override, no session", HumanBlockLine(ask("R-110", true), ""), "observer guard approve R-110 --global --ttl 15m"},
		{"every-use launch", ConfirmBlockLine(ask("R-168", false), "s-1"), "`observer launch` in their own terminal"},
		{"budget request", budgetRequestLine("B-621", ""), "observer request budget --tokens <amount>"},
		{"org-locked", requestAccessLine("R-171", "this command"), "observer request access --rule R-171"},
	}
	for _, tc := range cases {
		if !strings.Contains(tc.got, tc.want) {
			t.Errorf("%s: %q lacks %q", tc.name, tc.got, tc.want)
		}
		if strings.Contains(tc.got, "dashboard") {
			t.Errorf("%s: headless text names the dashboard: %q", tc.name, tc.got)
		}
	}
	for i, v := range requestAccessVariants {
		if got := v("observer: R-171 blocked it.", "`observer request access --rule R-171`"); strings.Contains(got, "dashboard") {
			t.Errorf("request-access variant %d names the dashboard: %q", i, got)
		}
	}
}
