package admission

import (
	"strings"
	"testing"
)

// TestOutputFamilyValidates is the admission.output schema, compile and
// lint table, one row per rule.
func TestOutputFamilyValidates(t *testing.T) {
	good := `{"mode":"enforce","applies_to":{"services":["chat"]},"criteria":[` +
		`{"id":"t","type":"denied_topics","topics":["competitor"],"decision":"flag"},` +
		`{"id":"p","type":"pii","categories":["card","email"],"action":"redact","target":"both","decision":"flag"},` +
		`{"id":"s","type":"secrets","decision":"deny","target":"tool_calls","tools":["shell"]},` +
		`{"id":"c","type":"custom","definition":"no medical advice","decision":"deny","fail_mode":"closed","timeout_ms":500},` +
		`{"id":"n","type":"tool_names","tools":["delete_repo","wire_money"],"decision":"deny"}]}`
	spec, canon, err := CompileOutputBody([]byte(good), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Mode != ModeEnforce || len(spec.Criteria) != 5 || spec.AppliesTo == nil || spec.Hash == "" || len(canon) == 0 {
		t.Fatalf("spec = %+v", spec)
	}
	if c := spec.Criteria[4]; c.Target != OutputTargetToolCalls || strings.Join(c.Tools, ",") != "delete_repo,wire_money" {
		t.Fatalf("tool_names criterion = %+v", c)
	}
	if c := spec.Criteria[0]; c.Target != OutputTargetText {
		t.Fatalf("default target = %q", c.Target)
	}
	if !OutputRequiresJudge(spec) {
		t.Fatal("custom criterion must need a judge")
	}
	body, _ := DecodeOutputBody([]byte(good), 1<<16)
	issues := LintOutput(body)
	if HasFatal(issues) || !issueContains(issues, OutputEnforcedMessage) {
		t.Fatalf("lint = %+v", issues)
	}

	bad := map[string]string{
		"unknown field":         `{"mode":"enforce","bogus":1}`,
		"trailing bytes":        `{"mode":"enforce"}{}`,
		"unknown mode":          `{"mode":"loud"}`,
		"unknown type":          `{"mode":"enforce","criteria":[{"id":"x","type":"jailbreak","decision":"deny"}]}`,
		"duplicate id":          `{"mode":"enforce","criteria":[{"id":"x","type":"pii","decision":"deny"},{"id":"x","type":"pii","decision":"deny"}]}`,
		"empty id":              `{"mode":"enforce","criteria":[{"id":"","type":"pii","decision":"deny"}]}`,
		"judged no definition":  `{"mode":"enforce","criteria":[{"id":"x","type":"custom","decision":"deny"}]}`,
		"topics none":           `{"mode":"enforce","criteria":[{"id":"x","type":"denied_topics","decision":"deny"}]}`,
		"tool_names no tools":   `{"mode":"enforce","criteria":[{"id":"x","type":"tool_names","decision":"deny"}]}`,
		"tool_names on text":    `{"mode":"enforce","criteria":[{"id":"x","type":"tool_names","tools":["a"],"target":"text","decision":"deny"}]}`,
		"unknown target":        `{"mode":"enforce","criteria":[{"id":"x","type":"pii","target":"headers","decision":"deny"}]}`,
		"unknown category":      `{"mode":"enforce","criteria":[{"id":"x","type":"pii","categories":["passport"],"decision":"deny"}]}`,
		"mask with deny":        `{"mode":"enforce","criteria":[{"id":"x","type":"pii","action":"mask","decision":"deny"}]}`,
		"action on topics":      `{"mode":"enforce","criteria":[{"id":"x","type":"denied_topics","topics":["a"],"action":"redact","decision":"flag"}]}`,
		"unknown decision":      `{"mode":"enforce","criteria":[{"id":"x","type":"pii","decision":"maybe"}]}`,
		"unknown fail mode":     `{"mode":"enforce","criteria":[{"id":"x","type":"pii","decision":"deny","fail_mode":"sideways"}]}`,
		"negative timeout":      `{"mode":"enforce","criteria":[{"id":"x","type":"pii","decision":"deny","timeout_ms":-1}]}`,
		"empty tool":            `{"mode":"enforce","criteria":[{"id":"x","type":"tool_names","tools":[" "],"decision":"deny"}]}`,
		"selector empty entry":  `{"mode":"enforce","applies_to":{"keys":[""]}}`,
		"input-only field":      `{"mode":"enforce","prefilter":{}}`,
		"input-only heuristics": `{"mode":"enforce","heuristics":"v2"}`,
	}
	for name, raw := range bad {
		if _, _, err := CompileOutputBody([]byte(raw), 1<<16); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	if got := OutputCriterionTypes(); strings.Join(got, ",") != "custom,dangerous_actions,denied_topics,pii,secrets,tool_names" {
		t.Fatalf("types = %v", got)
	}
	if !OutputEnforced {
		t.Fatal("OutputEnforced is true since W2-GUARD-WIRE evaluates output policies on the gateway and the node app lane")
	}
}

// TestOutputCanonicalIsOrderInvariant proves two equal bodies written
// differently hash the same.
func TestOutputCanonicalIsOrderInvariant(t *testing.T) {
	a, ca, err := CompileOutputBody([]byte(`{"mode":"observe","criteria":[{"id":"x","type":"pii","decision":"flag"}]}`), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	b, cb, err := CompileOutputBody([]byte(` { "criteria" : [ {"decision":"flag","type":"pii","id":"x"} ], "mode":"observe" } `), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) || a.Hash != b.Hash {
		t.Fatalf("canonical forms differ: %s vs %s", ca, cb)
	}
}
