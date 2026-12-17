//go:build sbo_omit_ui_dashboard

package main

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestHeadlessAdviceNamesNoDashboard pins the headless build (headless plan
// phase 1): the build without the node dashboard tells the policy package
// so, and the advice CLI surfaces print names the CLI step without sending
// anyone to a dashboard page this binary does not have. R-165's own advice
// follows (internal/policy TestAdviceWithoutDashboard).
func TestHeadlessAdviceNamesNoDashboard(t *testing.T) {
	if policy.DashboardInBuild() {
		t.Fatal("the build without the dashboard did not tell the policy package")
	}
	if got := orOnDashboard("Privacy page"); got != "" {
		t.Errorf("orOnDashboard = %q, want empty", got)
	}
	for name, text := range map[string]string{
		"depsAcceptHint":             depsAcceptHint,
		"osAcceptHint":               osAcceptHint,
		"lookupChooseHint":           lookupChooseHint,
		"benchmarkRemoteTrustAdvice": benchmarkRemoteTrustAdvice,
	} {
		if strings.Contains(text, "dashboard") {
			t.Errorf("%s names the dashboard in a build without it: %q", name, text)
		}
		if !strings.Contains(text, "`observer ") {
			t.Errorf("%s names no CLI step: %q", name, text)
		}
	}
	for _, r := range policy.Catalog() {
		if r.ID == "R-165" && strings.Contains(r.Advice, "dashboard Security page") {
			t.Errorf("R-165 advice names the Security page in a build without it: %q", r.Advice)
		}
	}
}
