package policy

import (
	"strings"
	"testing"
)

// TestAdviceWithoutDashboard pins the headless half of the build-aware
// advice (headless plan phase 1): in a binary without the node dashboard no
// builtin rule's advice sends the person to a dashboard page, and R-165's
// own advice names the CLI step they type in their own terminal. With the
// dashboard the page is still offered, before its CLI twin (the cli-parity
// rule, TestCLIParityL4AdviceNamesTheDashboard).
func TestAdviceWithoutDashboard(t *testing.T) {
	t.Cleanup(func() { SetDashboardInBuild(true) })
	nodePage := []string{"Observer dashboard", "the dashboard's", "on the dashboard"}

	SetDashboardInBuild(false)
	var r165 []string
	for _, r := range builtinRules() {
		for _, p := range nodePage {
			if strings.Contains(r.Advice, p) {
				t.Errorf("%s (%s): headless advice names %q: %s", r.ID, r.Doc, p, r.Advice)
			}
		}
		if r.ID == "R-165" {
			r165 = append(r165, r.Advice)
		}
	}
	if len(r165) == 0 {
		t.Fatal("no R-165 rows")
	}
	const cli = "the observer guard command they type in their own terminal"
	if !anyAdviceHas(r165, cli) {
		t.Errorf("headless R-165 advice does not name the CLI step %q", cli)
	}

	SetDashboardInBuild(true)
	var withDash []string
	for _, r := range builtinRules() {
		if r.ID == "R-165" {
			withDash = append(withDash, r.Advice)
		}
	}
	if !anyAdviceHas(withDash, "the developer decides, on the Observer dashboard Security page or with "+cli) {
		t.Errorf("R-165 advice with the dashboard lost the page: %q", withDash)
	}
}

// TestDashboardHintHelpers pins the helpers both ways.
func TestDashboardHintHelpers(t *testing.T) {
	t.Cleanup(func() { SetDashboardInBuild(true) })
	for _, in := range []bool{true, false} {
		SetDashboardInBuild(in)
		gotText, gotPlace := onlyWithDashboard("x"), dashboardPlace("Security > MCP")
		wantText, wantPlace := "", ""
		if in {
			wantText, wantPlace = "x", "Observer dashboard Security > MCP; "
		}
		if gotText != wantText || gotPlace != wantPlace {
			t.Errorf("in=%v: onlyWithDashboard=%q dashboardPlace=%q, want %q %q", in, gotText, gotPlace, wantText, wantPlace)
		}
	}
}

func anyAdviceHas(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
