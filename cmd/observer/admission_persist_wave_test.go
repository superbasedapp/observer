package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestApplyAdmissionEditorPolicyCarriesWaveOneFields pins L-209 ruling 5 on
// the persist path: the editor's normalize, scan_tool_results, applies_to
// and a criterion's fail_mode and timeout_ms reach [observability.admission].
func TestApplyAdmissionEditorPolicyCarriesWaveOneFields(t *testing.T) {
	p := admissionEditorPolicy{
		Mode: "enforce", Normalize: true, ScanToolResults: true,
		AppliesTo: &admissionEditorSelector{Services: []string{"bot"}, Keys: []string{"chat"}},
		Criteria: []admissionEditorCriterion{
			{ID: "p", Type: "pii", Categories: []string{"card"}, Action: "deny", Decision: "deny", FailMode: "closed", TimeoutMillis: 500},
		},
	}
	ac := applyAdmissionEditorPolicy(config.Config{}, p).Observability.Admission
	if !ac.Normalize || !ac.ScanToolResults {
		t.Fatalf("policy fields lost: %+v", ac)
	}
	if !reflect.DeepEqual(ac.AppliesTo, config.AdmissionSelectorConfig{Services: []string{"bot"}, Keys: []string{"chat"}}) {
		t.Fatalf("applies_to = %+v", ac.AppliesTo)
	}
	if c := ac.Criterion[0]; c.FailMode != "closed" || c.TimeoutMillis != 500 {
		t.Fatalf("criterion = %+v", c)
	}
}

// TestApplyAdmissionEditorPolicyOutput pins the node output policy on the
// persist path (lane W2-GUARD-WIRE): a posted output policy replaces
// [observability.admission.output], and an editor body without "output"
// keeps the block already on disk.
func TestApplyAdmissionEditorPolicyOutput(t *testing.T) {
	seed := config.Config{}
	seed.Observability.Admission.Output = config.AdmissionOutputConfig{Mode: "observe", Criterion: []config.AdmissionOutputCriterionConfig{{ID: "old", Type: "pii", Decision: "flag"}}}

	var p admissionEditorPolicy
	if err := json.Unmarshal([]byte(`{"mode":"observe"}`), &p); err != nil {
		t.Fatal(err)
	}
	if got := applyAdmissionEditorPolicy(seed, p).Observability.Admission.Output; !reflect.DeepEqual(got, seed.Observability.Admission.Output) {
		t.Fatalf("an input-only apply changed the output policy: %+v", got)
	}

	body := `{"mode":"observe","output":{"mode":"enforce","strict":true,"applies_to":{"services":["bot"]},` +
		`"criteria":[{"id":"t","type":"dangerous_actions","target":"tool_calls","tools":["shell"],"decision":"deny","fail_mode":"closed","timeout_ms":300}],` +
		`"hold":"hold_chars","hold_chars":16,"check_timeout_ms":1500,"order":["t"],"chain":true}}`
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	got := applyAdmissionEditorPolicy(seed, p).Observability.Admission.Output
	want := config.AdmissionOutputConfig{
		Mode: "enforce", Strict: true, AppliesTo: config.AdmissionSelectorConfig{Services: []string{"bot"}},
		Criterion: []config.AdmissionOutputCriterionConfig{{ID: "t", Type: "dangerous_actions", Target: "tool_calls", Tools: []string{"shell"}, Decision: "deny", FailMode: "closed", TimeoutMillis: 300}},
		Hold:      "hold_chars", HoldChars: 16, CheckTimeoutMillis: 1500, Order: []string{"t"}, Chain: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("output = %+v\nwant %+v", got, want)
	}
	// The config renders back to the same body (the GET the editor reads).
	if back := nodeOutputBodyFromConfig(got); !reflect.DeepEqual(*p.Output, back) {
		t.Fatalf("round trip = %+v, want %+v", back, *p.Output)
	}
}

// TestNodeOutputBodyOmitsUnsetWaveTwoFields pins the forward-compatibility
// rule of nodeOutputBody: a policy that sets no wave-2 field renders none of
// them, so a family build that predates them still compiles it.
func TestNodeOutputBodyOmitsUnsetWaveTwoFields(t *testing.T) {
	raw, err := json.Marshal(nodeOutputBodyFromConfig(config.AdmissionOutputConfig{Mode: "enforce", Criterion: []config.AdmissionOutputCriterionConfig{{ID: "t", Type: "tool_names", Tools: []string{"x"}, Decision: "deny"}}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"hold", "hold_chars", "check_timeout_ms", "order", "chain", "applies_to", "strict"} {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if _, has := m[k]; has {
			t.Errorf("unset %s rendered: %s", k, raw)
		}
	}
}
