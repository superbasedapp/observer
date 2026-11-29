package admission

import (
	"strings"
	"testing"
)

// TestChainWithTwoRewritingCriteriaIsFatal is review W2M-65 F2 (lead ruling
// L-237 (2)): chain on an admission.input policy with more than one mask or
// redact criterion is a fatal lint, and so a publish refusal, because a
// later rewrite's offsets index an earlier one's output and the AI gateway
// would refuse every request both match. One rewriting criterion under chain
// lints clean, as does any number without chain. admission.output's chain
// is unaffected (its guard replaces a part whole).
func TestChainWithTwoRewritingCriteriaIsFatal(t *testing.T) {
	email := CriterionInput{ID: "email", Type: "pii", Categories: []string{"email"}, Action: "redact", Decision: "flag"}
	card := CriterionInput{ID: "card", Type: "pii", Categories: []string{"card"}, Action: "mask", Decision: "allow"}
	tokens := CriterionInput{ID: "tokens", Type: "secrets", Action: "redact", Decision: "flag"}
	block := CriterionInput{ID: "block", Type: "secrets", Decision: "deny"}
	jail := CriterionInput{ID: "jail", Type: "jailbreak", Decision: "deny"}
	cases := []struct {
		name      string
		chain     bool
		criteria  []CriterionInput
		wantFatal bool
	}{
		{"chain, two rewriting criteria", true, []CriterionInput{email, card}, true},
		{"chain, three rewriting criteria", true, []CriterionInput{email, card, tokens, jail}, true},
		{"chain, one rewriting criterion beside deny criteria", true, []CriterionInput{email, block, jail}, false},
		{"chain, one rewriting criterion alone", true, []CriterionInput{email}, false},
		{"no chain, two rewriting criteria", false, []CriterionInput{email, card}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := PolicyInput{Mode: "enforce", Chain: tc.chain, Criteria: tc.criteria}
			issues := Lint(in)
			if got := issueContains(issues, chainRewritesMessage) && HasFatal(issues); got != tc.wantFatal {
				t.Fatalf("fatal chain finding = %v, want %v: %+v", got, tc.wantFatal, issues)
			}
			if !tc.wantFatal && HasFatal(issues) {
				t.Fatalf("unexpected fatal: %+v", issues)
			}
			raw, err := CanonicalJSON(BodyV1FromPolicyInput(in))
			if err != nil {
				t.Fatal(err)
			}
			err = PublishProblem(raw, 1<<16)
			if (err != nil) != tc.wantFatal {
				t.Fatalf("PublishProblem = %v, want refused %v", err, tc.wantFatal)
			}
			if err != nil && !strings.Contains(err.Error(), "chain with more than one mask or redact criterion") {
				t.Fatalf("PublishProblem names %v", err)
			}
		})
	}
	out := OutputBodyV1{Mode: "enforce", Chain: true, Criteria: []OutputCriterionBodyV1{
		{ID: "e", Type: "pii", Categories: []string{"email"}, Action: "redact", Decision: "flag"},
		{ID: "s", Type: "secrets", Action: "redact", Decision: "flag"},
	}}
	if issues := LintOutput(out); HasFatal(issues) {
		t.Fatalf("admission.output chain with two rewrites: %+v", issues)
	}
}

// TestJudgedCriterionUnderHoldCharsIsFatal is review W2M-66 F6 (lead ruling
// L-237 (2)): a custom (judged) output criterion under hold: hold_chars is a
// fatal lint and a compile refusal, naming the criterion, because hold_chars
// checks text on every chunk and the judge would be called once per chunk.
// The same criterion under every other hold mode, and a deterministic
// criterion under hold_chars, are accepted.
func TestJudgedCriterionUnderHoldCharsIsFatal(t *testing.T) {
	custom := `{"id":"tone","type":"custom","definition":"no rude replies","decision":"deny"}`
	pii := `{"id":"p","type":"pii","categories":["email"],"decision":"deny"}`
	cases := []struct {
		name      string
		hold      string
		criteria  string
		wantFatal bool
	}{
		{"hold_chars, custom", `"hold":"hold_chars","hold_chars":16`, custom, true},
		{"hold_chars, custom beside pii", `"hold":"hold_chars","hold_chars":16`, pii + "," + custom, true},
		{"hold_chars, pii only", `"hold":"hold_chars","hold_chars":16`, pii, false},
		{"default hold (part_complete), custom", `"hold":""`, custom, false},
		{"part_complete, custom", `"hold":"part_complete"`, custom, false},
		{"buffer_all, custom", `"hold":"buffer_all"`, custom, false},
		{"pass, custom", `"hold":"pass"`, custom, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"mode":"enforce",` + tc.hold + `,"criteria":[` + tc.criteria + `]}`
			body, err := DecodeOutputBody([]byte(raw), 1<<16)
			if err != nil {
				t.Fatal(err)
			}
			issues := LintOutput(body)
			found := false
			for _, i := range issues {
				if i.Fatal && i.Message == outputJudgedHoldCharsMessage {
					found = true
					if i.CriterionID != "tone" {
						t.Errorf("finding names criterion %q, want tone", i.CriterionID)
					}
				}
			}
			if found != tc.wantFatal || (!tc.wantFatal && HasFatal(issues)) {
				t.Fatalf("issues = %+v, want the hold_chars refusal %v", issues, tc.wantFatal)
			}
			_, _, err = CompileOutputBody([]byte(raw), 1<<16)
			if (err != nil) != tc.wantFatal {
				t.Fatalf("compile = %v, want refused %v", err, tc.wantFatal)
			}
			if err != nil && !strings.Contains(err.Error(), `criterion "tone"`) {
				t.Fatalf("compile error %v does not name the criterion", err)
			}
		})
	}
}
