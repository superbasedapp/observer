package admission

import (
	"strings"
	"testing"
)

// TestRedactionScopeByPath pins where a mask or redact criterion may be
// published since lane W2-GUARD-WIRE: admission.input passes with one
// advisory naming the paths that do not rewrite; the Plane B path is still
// refused; a policy without a rewriting criterion gets neither.
func TestRedactionScopeByPath(t *testing.T) {
	mask, _, err := CompileBody([]byte(`{"mode":"enforce","criteria":[{"id":"p","type":"pii","action":"mask","decision":"flag"}]}`), 1<<20)
	if err != nil {
		t.Fatalf("compile mask: %v", err)
	}
	plain, _, err := CompileBody([]byte(`{"mode":"enforce","criteria":[{"id":"p","type":"pii","action":"deny","decision":"deny"}]}`), 1<<20)
	if err != nil {
		t.Fatalf("compile deny: %v", err)
	}
	if err := GatewayRedactionProblem(mask); err != nil {
		t.Errorf("app path refuses mask: %v", err)
	}
	if w := RedactionPathWarnings(mask); len(w) != 1 || w[0] != RedactionPathsMessage {
		t.Errorf("RedactionPathWarnings(mask) = %v", w)
	}
	if err := PlaneBRedactionProblem(mask); err == nil || !strings.Contains(err.Error(), RedactionNotAppliedMessage) || !strings.Contains(err.Error(), `"p"`) {
		t.Errorf("PlaneBRedactionProblem(mask) = %v", err)
	}
	if err := PlaneBRedactionProblem(plain); err != nil {
		t.Errorf("PlaneBRedactionProblem(deny) = %v", err)
	}
	if w := RedactionPathWarnings(plain); len(w) != 0 {
		t.Errorf("RedactionPathWarnings(deny) = %v", w)
	}
}
