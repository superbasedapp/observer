package admission

import (
	"strings"
	"testing"
)

// TestRedactionPathsMessageReachesTheNodeLint is the lint half of review
// W2M-65 F4: the advisory now says the SDK admit endpoint and the node's own
// admission refuse a request they would rewrite, and a node's own policy
// (the zero context, where the node's admission is the enforcement point)
// carries it as well as a distributed gateway body. A gateway body that is
// not distributed, and a policy that rewrites nothing, carry none.
func TestRedactionPathsMessageReachesTheNodeLint(t *testing.T) {
	if !strings.Contains(RedactionPathsMessage, "refuse") || !strings.Contains(RedactionPathsMessage, CriterionRedactionUnavailable) ||
		strings.Contains(RedactionPathsMessage, "record the criterion without rewriting") {
		t.Fatalf("RedactionPathsMessage is stale: %q", RedactionPathsMessage)
	}
	mask := PolicyInput{Mode: "enforce", Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "mask", Decision: "flag"}}}
	deny := PolicyInput{Mode: "enforce", Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "deny", Decision: "deny"}}}
	for _, tc := range []struct {
		name string
		in   PolicyInput
		ctx  LintContext
		want bool
	}{
		{"node's own policy", mask, LintContext{}, true},
		{"distributed gateway body", mask, LintContext{GatewayEnforced: true, Distributed: true}, true},
		{"gateway body, not distributed", mask, LintContext{GatewayEnforced: true}, false},
		{"no rewriting criterion", deny, LintContext{}, false},
	} {
		issues := LintFor(tc.in, tc.ctx)
		if got := issueContains(issues, RedactionPathsMessage); got != tc.want {
			t.Errorf("%s: advisory = %v, want %v: %+v", tc.name, got, tc.want, issues)
		}
		if HasFatal(issues) {
			t.Errorf("%s: fatal: %+v", tc.name, issues)
		}
	}
}
