package admission

import (
	"strings"
	"testing"
)

// TestDetectorVocabularyCompiles pins Compile's handling of the new fields:
// normalized categories and action on a detector, hard errors for unknown
// values and for detector fields on another type.
func TestDetectorVocabularyCompiles(t *testing.T) {
	ok := PolicyInput{Heuristics: " V2 ", Criteria: []CriterionInput{
		{ID: "p", Type: "pii", Categories: []string{" Card ", "email"}, Action: "MASK", Decision: "flag"},
		{ID: "s", Type: "secrets", Categories: []string{"github_pat"}, Action: "deny", Decision: "deny"},
		{ID: "j", Type: "jailbreak", Decision: "deny"},
	}}
	spec, err := Compile(ok)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Heuristics != HeuristicsV2 {
		t.Errorf("heuristics = %q", spec.Heuristics)
	}
	if c := spec.Criteria[0]; c.Action != ActionMask || strings.Join(c.Categories, ",") != "card,email" {
		t.Errorf("pii criterion = %+v", c)
	}
	if RequiresJudge(spec) {
		t.Error("detector criteria must not require a judge")
	}
	bad := map[string]PolicyInput{
		"unknown heuristics":        {Heuristics: "v9"},
		"unknown action":            {Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "shred", Decision: "deny"}}},
		"unknown pii category":      {Criteria: []CriterionInput{{ID: "p", Type: "pii", Categories: []string{"passport"}, Decision: "deny"}}},
		"pii category on secrets":   {Criteria: []CriterionInput{{ID: "s", Type: "secrets", Categories: []string{"card"}, Decision: "deny"}}},
		"categories on topics":      {Criteria: []CriterionInput{{ID: "t", Type: "denied_topics", Topics: []string{"x"}, Categories: []string{"card"}, Decision: "deny"}}},
		"action on judged":          {Criteria: []CriterionInput{{ID: "v", Type: "custom", Definition: "d", Action: "mask", Decision: "flag"}}},
		"entropy is not a category": {Criteria: []CriterionInput{{ID: "s", Type: "secrets", Categories: []string{"entropy"}, Decision: "deny"}}},
	}
	for name, in := range bad {
		if _, err := Compile(in); err == nil {
			t.Errorf("%s: Compile accepted it", name)
		}
	}
}

// TestVocabularyLint is the lint table for the new vocabulary, one row per
// rule.
func TestVocabularyLint(t *testing.T) {
	tests := []struct {
		name      string
		in        PolicyInput
		wantFatal bool
		wantMsg   string
	}{
		{"pii mask flag", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "mask", Decision: "flag"}}}, false, ""},
		{"pii no categories", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Decision: "deny"}}}, false, ""},
		{"mask with deny", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "mask", Decision: "deny"}}}, true, "rewrite the request"},
		{"redact with ask", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "redact", Decision: "ask"}}}, true, "rewrite the request"},
		{"action deny with flag", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "deny", Decision: "flag"}}}, true, "action deny needs decision deny"},
		{"unknown category", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Categories: []string{"passport"}, Decision: "deny"}}}, true, "unknown pii category"},
		{"unknown secret type", PolicyInput{Criteria: []CriterionInput{{ID: "s", Type: "secrets", Categories: []string{"nope"}, Decision: "deny"}}}, true, "unknown secrets category"},
		{"unknown action", PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "shred", Decision: "deny"}}}, true, "unknown action"},
		{"detector fields on topics", PolicyInput{Criteria: []CriterionInput{{ID: "t", Type: "denied_topics", Topics: []string{"x"}, Action: "mask", Decision: "flag"}}}, true, "apply only to pii and secrets"},
		{"unknown heuristics", PolicyInput{Heuristics: "v3"}, true, "unknown heuristics"},
		{"v2 without jailbreak", PolicyInput{Heuristics: "v2", Criteria: []CriterionInput{{ID: "p", Type: "pii", Decision: "deny"}}}, false, "changes nothing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issues := Lint(tc.in)
			if got := HasFatal(issues); got != tc.wantFatal {
				t.Fatalf("fatal = %v, want %v: %+v", got, tc.wantFatal, issues)
			}
			if tc.wantMsg != "" && !issueContains(issues, tc.wantMsg) {
				t.Fatalf("no issue mentions %q: %+v", tc.wantMsg, issues)
			}
		})
	}
}

func issueContains(issues []Issue, s string) bool {
	for _, i := range issues {
		if strings.Contains(i.Message, s) {
			return true
		}
	}
	return false
}

// TestMaskRefusedWhereNotApplied pins the RedactionApplied rule. Since lane
// W2-GUARD-WIRE the AI gateway applies a redaction, so mask and redact pass
// lint in a gateway-enforced family as they always did for a node or an
// admit() caller, and GatewayRedactionProblem has nothing to refuse. (The
// name is kept so the wave-1 run lists stay valid.)
func TestMaskRefusedWhereNotApplied(t *testing.T) {
	if !RedactionApplied {
		t.Fatal("RedactionApplied is true since W2-GUARD-WIRE applies a redaction on the gateway path")
	}
	for _, action := range []string{"mask", "redact"} {
		in := PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: action, Decision: "flag"}}}
		gw := LintFor(in, LintContext{GatewayEnforced: true})
		if HasFatal(gw) || issueContains(gw, RedactionNotAppliedMessage) {
			t.Errorf("%s in a gateway family refused: %+v", action, gw)
		}
		if node := LintFor(in, LintContext{}); HasFatal(node) {
			t.Errorf("%s for a node or admit() caller refused: %+v", action, node)
		}
		spec, err := Compile(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := GatewayRedactionProblem(spec); err != nil {
			t.Errorf("%s: GatewayRedactionProblem = %v, want nil", action, err)
		}
		if !UsesRewrite(spec) {
			t.Errorf("%s: UsesRewrite = false", action)
		}
	}
	deny := PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Action: "deny", Decision: "deny"}, {ID: "q", Type: "secrets", Decision: "flag"}}}
	if issues := LintFor(deny, LintContext{GatewayEnforced: true}); HasFatal(issues) {
		t.Errorf("deny/flag refused in a gateway family: %+v", issues)
	}
	spec, _ := Compile(deny)
	if UsesRewrite(spec) || GatewayRedactionProblem(spec) != nil {
		t.Errorf("deny/flag policy: UsesRewrite=%v problem=%v", UsesRewrite(spec), GatewayRedactionProblem(spec))
	}
}

// TestSelectorLint is the applies_to lint table.
func TestSelectorLint(t *testing.T) {
	many := make([]string, MaxSelectorEntries+1)
	for i := range many {
		many[i] = "svc-" + strings.Repeat("x", i+1)
	}
	tests := []struct {
		name      string
		sel       *Selector
		ctx       LintContext
		wantFatal bool
		wantMsg   string
	}{
		{"nil", nil, LintContext{}, false, ""},
		{"valid", &Selector{Services: []string{"a"}, Keys: []string{"k1"}, Models: []string{"gpt-*"}, Tags: []string{"prod"}}, LintContext{}, false, ""},
		{"cap", &Selector{Services: many}, LintContext{}, true, "more than the 64 allowed"},
		{"at cap", &Selector{Keys: many[:MaxSelectorEntries]}, LintContext{}, false, ""},
		{"empty entry", &Selector{Tags: []string{" "}}, LintContext{}, true, "empty entry"},
		{"duplicate", &Selector{Models: []string{"m", "m"}}, LintContext{}, true, "twice"},
		{"unknown service", &Selector{Services: []string{"ghost"}}, LintContext{KnownServices: []string{"chat"}}, false, "does not have yet"},
		{"known service", &Selector{Services: []string{"CHAT"}}, LintContext{KnownServices: []string{"chat"}}, false, ""},
		{"unknown key", &Selector{Keys: []string{"k9"}}, LintContext{KnownKeys: []string{"k1"}}, false, "does not have yet"},
		{"present but empty", &Selector{}, LintContext{}, false, "applies to everything"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issues := LintFor(PolicyInput{AppliesTo: tc.sel, Criteria: []CriterionInput{{ID: "j", Type: "jailbreak", Decision: "deny"}}}, tc.ctx)
			if got := HasFatal(issues); got != tc.wantFatal {
				t.Fatalf("fatal = %v, want %v: %+v", got, tc.wantFatal, issues)
			}
			if tc.wantMsg != "" && !issueContains(issues, tc.wantMsg) {
				t.Fatalf("no issue mentions %q: %+v", tc.wantMsg, issues)
			}
			if tc.wantMsg == "" && len(issues) != 0 {
				t.Fatalf("unexpected issues: %+v", issues)
			}
		})
	}
}

// TestExistingPoliciesUnchanged proves every existing fixture still
// compiles to the hash it had on the base, carries none of the new
// vocabulary, lints as before and needs no newer agent.
func TestExistingPoliciesUnchanged(t *testing.T) {
	for name, in := range hashGoldenFixtures {
		spec, err := Compile(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if spec.Hash != hashGoldenWant[name] {
			t.Errorf("%s: hash changed", name)
		}
		if spec.Heuristics != "" {
			t.Errorf("%s: heuristics %q", name, spec.Heuristics)
		}
		for _, c := range spec.Criteria {
			if c.Action != "" || c.Categories != nil {
				t.Errorf("%s: criterion %s gained detector fields", name, c.ID)
			}
		}
		if v := RequiredAgentVersion(BodyV1FromPolicyInput(in)); v != "" {
			t.Errorf("%s: needs agent %s", name, v)
		}
		before := len(Lint(in))
		if after := len(LintFor(in, LintContext{GatewayEnforced: true, Distributed: true})); after != before {
			t.Errorf("%s: gateway lint has %d issues, node lint %d", name, after, before)
		}
	}
}

// TestHashCoversNewVocabulary proves each new field changes the hash once
// set, one case per field.
func TestHashCoversNewVocabulary(t *testing.T) {
	base := PolicyInput{Criteria: []CriterionInput{{ID: "p", Type: "pii", Decision: "deny"}, {ID: "j", Type: "jailbreak", Decision: "deny"}}}
	baseSpec, err := Compile(base)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(in *PolicyInput){
		"heuristics": func(in *PolicyInput) { in.Heuristics = "v2" },
		"categories": func(in *PolicyInput) {
			in.Criteria = cloneCriteria(in.Criteria)
			in.Criteria[0].Categories = []string{"card"}
		},
		"action": func(in *PolicyInput) { in.Criteria = cloneCriteria(in.Criteria); in.Criteria[0].Action = "deny" },
	} {
		in := base
		mutate(&in)
		spec, err := Compile(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if spec.Hash == baseSpec.Hash {
			t.Errorf("setting %s left the hash unchanged", name)
		}
	}
}
