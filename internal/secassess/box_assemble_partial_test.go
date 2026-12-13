package secassess

import (
	"slices"
	"testing"
)

// TestBoxAssemblePartialNoteFollowsTheEnginesReason: a counted step that said part of the
// project was not matched in full carries the partial-coverage sentence, whether it lists
// findings or none; a step that did not say it carries none, and a step that does not
// count (unknown) is worded by its own reason instead.
func TestBoxAssemblePartialNoteFollowsTheEnginesReason(t *testing.T) {
	onlyTheSample := func() []BoxFinding {
		spec, _ := BoxCanaryFor(BoxSAST, testNonce)
		return []BoxFinding{{RuleID: spec.RuleIDs[0], Path: spec.File, Level: "error", Line: 5}}
	}
	cases := []struct {
		name     string
		edit     func(*BoxStepRaw)
		status   BoxStatus
		wantNote bool
	}{
		{"findings and partial", func(r *BoxStepRaw) { r.EngineReason = BoxReasonPartial }, BoxStatusFound, true},
		{"nothing listed and partial (clean)", func(r *BoxStepRaw) {
			r.EngineOutcome, r.EngineReason, r.Findings = "clean", BoxReasonPartial, onlyTheSample()
		}, BoxStatusNoneReported, true},
		{"findings and whole", func(*BoxStepRaw) {}, BoxStatusFound, false},
		{"nothing listed and whole (clean)", func(r *BoxStepRaw) { r.EngineOutcome, r.Findings = "clean", onlyTheSample() }, BoxStatusNoneReported, false},
		{"engine failed", func(r *BoxStepRaw) { r.EngineOutcome, r.EngineReason = "failed", BoxReasonPartial }, BoxStatusUnknown, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := sastRaw(boxTestFinding(1))
			raw.Findings = slices.Clone(raw.Findings)
			tc.edit(&raw)
			r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
			if r.Status != tc.status {
				t.Fatalf("status = %s (%s), want %s", r.Status, r.Reason, tc.status)
			}
			if got := slices.Contains(r.Notes, BoxPartialNote); got != tc.wantNote {
				t.Errorf("partial note present = %v, want %v (notes %q)", got, tc.wantNote, r.Notes)
			}
		})
	}
}
