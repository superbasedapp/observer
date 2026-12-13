package secassess

import (
	"errors"
	"testing"
)

// Only the file BoxSARIF writes for an incomplete assessment that kept no finding is Observer's
// own empty file; every neighbour of it (another tool, no results key, a run that says it
// succeeded, no invocation, two runs, no run) is not.
func TestPrepareSARIFOwnEmptyIsExact(t *testing.T) {
	u := threeUnscanned()
	own, _, _ := BoxSARIF(nil, &u)
	const head = `{"version":"2.1.0","runs":[`
	for _, tc := range []struct {
		name  string
		sarif string
		own   bool
	}{
		{"the file BoxSARIF writes", string(own), true},
		{"a hand-written copy of it", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`, true},
		{"no run at all", `{"version":"2.1.0"}`, false},
		{"an empty runs array", head + `]}`, false},
		{"another tool", head + `{"tool":{"driver":{"name":"semgrep"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`, false},
		{"another tool, no results key", head + `{"tool":{"driver":{"name":"semgrep"}}}]}`, false},
		{"our tool, no results key", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}]}]}`, false},
		{"our tool, null results", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}],"results":null}]}`, false},
		{"our tool, a run that says it succeeded", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`, false},
		{"our tool, no executionSuccessful", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{}],"results":[]}]}`, false},
		{"our tool, no invocation", head + `{"tool":{"driver":{"name":"observer-assessment"}},"results":[]}]}`, false},
		{"our tool, two invocations", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false},{"executionSuccessful":false}],"results":[]}]}`, false},
		{"two runs", head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}],"results":[]},{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := PrepareSARIF([]byte(tc.sarif), BoxAssessment, testRun)
			if !errors.Is(err, ErrNoPreparable) || !p.HoldsNoResult() || p.OwnEmpty != tc.own {
				t.Fatalf("err %v, holds no result %v, own empty %v (want %v)", err, p.HoldsNoResult(), p.OwnEmpty, tc.own)
			}
		})
	}
}
