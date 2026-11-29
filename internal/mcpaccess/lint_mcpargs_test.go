package mcpaccess

import (
	"encoding/json"
	"strings"
	"testing"
)

// mcpargsSpec is the golden spec with grant g1 mutated.
func mcpargsSpec(mut func(g *Grant), judge bool) Spec {
	s := goldenSpec()
	s.Grants = append([]Grant(nil), s.Grants...)
	s.Registry.JudgeConfigured = judge
	mut(&s.Grants[0])
	return s
}

// TestLintAcceptsJudgeAndTaint: the judge effect and named taints lint
// clean (they were feature_unavailable before W2-MCPARGS), and so do args
// predicates and a result scan on a tools/call allow.
func TestLintAcceptsJudgeAndTaint(t *testing.T) {
	cases := map[string]Spec{
		"judge with a judge configured": mcpargsSpec(func(g *Grant) {
			g.Effect = EffectJudge
			pdpc(&g.Conditions).Judge = &JudgeSpec{Criterion: "refuse issues that mention credentials"}
		}, true),
		"named taints": mcpargsSpec(func(g *Grant) { pdpc(&g.Conditions).Taints = []string{"pii", "secrets.github_pat", "pii.card"} }, false),
		"args and result scan": mcpargsSpec(func(g *Grant) {
			pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "repo", Op: ArgPrefix, Prefix: "acme/"}}
			pdpc(&g.Conditions).ResultScan = &ResultScan{Detectors: []string{"secrets"}, Action: ResultRedact}
		}, false),
	}
	for name, spec := range cases {
		ps := Lint(spec, 0)
		if HasErrors(ps) {
			t.Errorf("%s: lint errors %v", name, ps)
		}
		for _, p := range ps {
			if p.Code == CodeFeatureUnavailable || p.Code == CodeJudgeNotConfigured {
				t.Errorf("%s: unexpected %v", name, p)
			}
		}
		if _, err := Normalize(spec, 0); err != nil {
			t.Errorf("%s: Normalize: %v", name, err)
		}
	}
	// No judge wired: a WARN, never an error, and the grant still compiles.
	ps := Lint(mcpargsSpec(func(g *Grant) { g.Effect = EffectJudge }, false), 0)
	if HasErrors(ps) || !Has(ps, CodeJudgeNotConfigured) {
		t.Fatalf("judge without a judge: %v", ps)
	}
}

// TestLintRejectsUnknownTaint and the other new error rows.
func TestLintRejectsUnknownTaint(t *testing.T) {
	cases := []struct {
		name string
		mut  func(g *Grant)
		code string
	}{
		{"unknown taint name", func(g *Grant) { pdpc(&g.Conditions).Taints = []string{"pii.passport"} }, CodeUnknownTaint},
		{"unknown taint family", func(g *Grant) { pdpc(&g.Conditions).Taints = []string{"toxic"} }, CodeUnknownTaint},
		{"legacy unnamed taint", func(g *Grant) { g.Conditions.Taint = true }, CodeUnknownTaint},
		{"too many taints", func(g *Grant) {
			for i := 0; i <= MaxGrantTaints; i++ {
				pdpc(&g.Conditions).Taints = append(pdpc(&g.Conditions).Taints, "pii")
			}
		}, CodeUnknownTaint},
		{"bad arg op", func(g *Grant) { pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "a", Op: "like"}} }, CodeInvalidArgPredicate},
		{"unsafe arg regex", func(g *Grant) { pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "a", Op: ArgRegex, Pattern: "(a+)+"}} }, CodeInvalidArgPredicate},
		{"empty path segment", func(g *Grant) {
			pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "a..b", Op: ArgEquals, Value: json.RawMessage(`1`)}}
		}, CodeInvalidArgPredicate},
		{"args on a read grant", func(g *Grant) {
			g.Action = ActionRead
			pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "a", Op: ArgEquals, Value: json.RawMessage(`1`)}}
		}, CodeCallOnlyCondition},
		{"unknown result detector", func(g *Grant) {
			pdpc(&g.Conditions).ResultScan = &ResultScan{Detectors: []string{"pii.dna"}, Action: ResultBlock}
		}, CodeInvalidResultScan},
		{"unknown result action", func(g *Grant) { pdpc(&g.Conditions).ResultScan = &ResultScan{Action: "quarantine"} }, CodeInvalidResultScan},
		{"judge block on an allow", func(g *Grant) { pdpc(&g.Conditions).Judge = &JudgeSpec{Criterion: "x"} }, CodeInvalidJudge},
		{"judge criterion too long", func(g *Grant) {
			g.Effect = EffectJudge
			pdpc(&g.Conditions).Judge = &JudgeSpec{Criterion: strings.Repeat("c", MaxJudgeCriterionBytes+1)}
		}, CodeInvalidJudge},
		{"taints on a deny", func(g *Grant) { g.Effect = EffectDeny; pdpc(&g.Conditions).Taints = []string{"pii"} }, CodeConditionOnDeny},
	}
	for _, c := range cases {
		ps := Lint(mcpargsSpec(c.mut, true), 0)
		if !HasErrors(ps) || !Has(ps, c.code) {
			t.Errorf("%s: want error %s, got %v", c.name, c.code, ps)
		}
	}
}

// TestPDPConditionsKeepTheCompiledShape: a grant that sets none of the new
// conditions encodes exactly as before (omitempty), so no compiled_hash of
// an existing publication moves; the CEL target renders a judge grant as an
// allow (the PDP decides it) and ignores the PDP-owned conditions.
func TestPDPConditionsKeepTheCompiledShape(t *testing.T) {
	b, err := json.Marshal(Conditions{})
	if err != nil || string(b) != "{}" {
		t.Fatalf("empty conditions encode as %s (%v)", b, err)
	}
	if _, err := json.Marshal(Registry{JudgeConfigured: true}); err != nil {
		t.Fatal(err)
	}
	if rb, _ := json.Marshal(Registry{JudgeConfigured: true}); strings.Contains(string(rb), "judge") {
		t.Fatalf("JudgeConfigured serialised: %s", rb)
	}
	plain, err := CompileCEL(goldenSpec(), 0)
	if err != nil {
		t.Fatal(err)
	}
	withConds := mcpargsSpec(func(g *Grant) {
		pdpc(&g.Conditions).Args = []ArgPredicate{{Path: "repo", Op: ArgPrefix, Prefix: "acme/"}}
		pdpc(&g.Conditions).Taints = []string{"pii"}
		pdpc(&g.Conditions).ResultScan = &ResultScan{Action: ResultTaint}
	}, true)
	got, err := CompileCEL(withConds, 0)
	if err != nil {
		t.Fatal(err)
	}
	pv, _ := plain.ByVServer("vs-gh")
	gv, _ := got.ByVServer("vs-gh")
	if RenderYAML(pv, 0) != RenderYAML(gv, 0) {
		t.Fatal("PDP-owned conditions changed the CEL rendering")
	}
	judge := mcpargsSpec(func(g *Grant) { g.Effect = EffectJudge }, true)
	jset, err := CompileCEL(judge, 0)
	if err != nil {
		t.Fatal(err)
	}
	jv, _ := jset.ByVServer("vs-gh")
	if RenderYAML(jv, 0) != RenderYAML(pv, 0) {
		t.Fatal("a judge grant must render as the allow it replaces (the PDP owns the verdict)")
	}
	// The three PDP targets agree on judge and report the judge class.
	in := EvalInput{Principal: Principal{Product: "claude-code", ClientAttestation: "process_attested"}, VServer: "vs-gh", Action: ActionCall, Server: "gh", Name: "create_issue"}
	sim, err := Simulate(judge, in, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !sim.Agree {
		t.Fatalf("targets disagree on judge: %+v", sim)
	}
}

// pdpc returns c's PDP conditions, allocating them.
func pdpc(c *Conditions) *PDPConditions {
	if c.PDPConditions == nil {
		c.PDPConditions = &PDPConditions{}
	}
	return c.PDPConditions
}

// TestConditionsStayComparableAndFlat: the PDP conditions ride an embedded
// pointer, so Conditions stays comparable (regstore compares it with ==),
// decodes strictly from the flat JSON keys, and encodes back flat.
func TestConditionsStayComparableAndFlat(t *testing.T) {
	var c Conditions
	if c != (Conditions{}) {
		t.Fatal("zero conditions compare unequal")
	}
	raw := `{"requires_cred_assurance":"node_enrolled","args":[{"path":"repo","op":"prefix","prefix":"acme/"}],"taints":["pii"],"result_scan":{"action":"block"}}`
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	if c == (Conditions{}) || len(c.PDPArgs()) != 1 || c.PDPTaints()[0] != "pii" || c.PDPResultScan().Action != ResultBlock || c.PDPJudge() != nil {
		t.Fatalf("decoded %+v", c)
	}
	b, _ := json.Marshal(c)
	if string(b) != `{"requires_cred_assurance":"node_enrolled","args":[{"path":"repo","op":"prefix","prefix":"acme/"}],"taints":["pii"],"result_scan":{"action":"block"}}` {
		t.Fatalf("encoded %s", b)
	}
	var plain Conditions
	if plain.PDPArgs() != nil || plain.PDPTaints() != nil || plain.PDPJudge() != nil || plain.PDPResultScan() != nil {
		t.Fatal("accessors on nil PDP conditions must be nil")
	}
}
