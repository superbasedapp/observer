//go:build !sbo_omit_security

package dashboard

import (
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestSecurityAssessBoxPlanCarriesTheScanLimits: the plan block's "limits" (the dialog's "What this
// measures and what it does not") are exactly the report's sentences, in order, including that git history
// is not scanned, that files left out of the copy are not scanned and that files in a language the rules do not cover are not looked at.
func TestSecurityAssessBoxPlanCarriesTheScanLimits(t *testing.T) {
	h, _ := boxHarness(t, "")
	p := h.boxPlan("")
	if p.Box == nil {
		t.Fatalf("plan: %+v", p)
	}
	if !slices.Equal(p.Box.Limits, secassess.BoxScanLimits) {
		t.Fatalf("limits = %q, want the report's %q", p.Box.Limits, secassess.BoxScanLimits)
	}
	for _, want := range []string{secassess.BoxLimitHistory, secassess.BoxLimitLeftOut, secassess.BoxLimitNoRules} {
		if !slices.Contains(p.Box.Limits, want) {
			t.Errorf("the plan's limits lack %q", want)
		}
	}
}
