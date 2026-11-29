package admission

import (
	"strings"
	"testing"
)

// externalPolicy is a policy with one external criterion naming def.
func externalPolicy(def string) PolicyInput {
	return PolicyInput{
		Mode: "enforce",
		Criteria: []CriterionInput{{
			ID: "ext", Type: string(TypeExternal), Definition: def, Decision: "deny",
			FailMode: "closed", TimeoutMillis: 250,
		}},
	}
}

// issueWith returns the issues whose message contains sub.
func issueWith(issues []Issue, sub string) []Issue {
	var out []Issue
	for _, i := range issues {
		if strings.Contains(i.Message, sub) {
			out = append(out, i)
		}
	}
	return out
}

// TestExternalCriterionGatewayOnly: an external criterion is fatal in a
// node's own policy, clean in a gateway-enforced one, advisory when that
// body is also distributed; a malformed or empty detector id is fatal; and
// categories or an action on one are refused by Compile and Lint.
func TestExternalCriterionGatewayOnly(t *testing.T) {
	in := externalPolicy("bedrock-main")
	if !TypeExternal.Known() {
		t.Fatal("TypeExternal is not a known type")
	}
	if TypeExternal.Judged() || TypeExternal.IsDetector() {
		t.Fatal("external is neither judged nor a category detector")
	}

	node := Lint(in)
	if got := issueWith(node, ExternalGatewayOnlyMessage); len(got) != 1 || !got[0].Fatal || got[0].CriterionID != "ext" {
		t.Fatalf("node lint = %+v, want one fatal gateway-only issue", node)
	}
	if issueWith(node, "unknown criterion type") != nil {
		t.Fatalf("node lint calls external unknown: %+v", node)
	}

	gw := LintFor(in, LintContext{GatewayEnforced: true})
	if HasFatal(gw) || len(gw) != 0 {
		t.Fatalf("gateway lint = %+v, want clean", gw)
	}

	dist := LintFor(in, LintContext{GatewayEnforced: true, Distributed: true})
	if HasFatal(dist) {
		t.Fatalf("distributed gateway lint is fatal: %+v", dist)
	}
	if got := issueWith(dist, ExternalNotServedMessage); len(got) != 1 || got[0].Fatal {
		t.Fatalf("distributed lint = %+v, want the not-served advisory", dist)
	}
	if err := PublishProblem(mustBody(t, in), 1<<16); err != nil {
		t.Fatalf("PublishProblem = %v, want publishable", err)
	}

	for _, def := range []string{"", "  ", "Bedrock", "-lead", "has space", strings.Repeat("a", 65), "a/b"} {
		issues := LintFor(externalPolicy(def), LintContext{GatewayEnforced: true})
		if !HasFatal(issues) {
			t.Errorf("definition %q: lint = %+v, want fatal", def, issues)
		}
	}
	for _, def := range []string{"a", "azure_cs.1", "hook-7", strings.Repeat("a", 64)} {
		if issues := LintFor(externalPolicy(def), LintContext{GatewayEnforced: true}); HasFatal(issues) {
			t.Errorf("definition %q: lint = %+v, want clean", def, issues)
		}
	}

	withCats := externalPolicy("bedrock-main")
	withCats.Criteria[0].Categories = []string{"card"}
	if _, err := Compile(withCats); err == nil {
		t.Error("Compile accepted categories on an external criterion")
	}
	if !HasFatal(LintFor(withCats, LintContext{GatewayEnforced: true})) {
		t.Error("Lint accepted categories on an external criterion")
	}
	withAction := externalPolicy("bedrock-main")
	withAction.Criteria[0].Action = "deny"
	if _, err := Compile(withAction); err == nil {
		t.Error("Compile accepted an action on an external criterion")
	}

	spec, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	c := spec.Criteria[0]
	if c.Type != TypeExternal || c.Definition != "bedrock-main" || c.FailMode != "closed" || c.TimeoutMillis != 250 || c.Decision != DecisionDeny {
		t.Fatalf("compiled = %+v", c)
	}
}

// mustBody renders a policy as its canonical wire body.
func mustBody(t *testing.T, in PolicyInput) []byte {
	t.Helper()
	raw, err := CanonicalJSON(BodyV1FromPolicyInput(in))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// extDetUses is one body per W2-EXTDET row of agentVersionRows, with the
// version it needs (TestRequiredAgentVersionHasARowPerWaveOneUse counts
// these rows).
var extDetUses = map[string]struct {
	body, version string
}{
	"type:external":            {`{"mode":"enforce","criteria":[{"id":"x","type":"external","definition":"bedrock-main","decision":"deny"}]}`, ExternalAgentVersion},
	"category:mrn":             {`{"mode":"enforce","criteria":[{"id":"p","type":"pii","categories":["mrn"],"decision":"deny"}]}`, ExtDetAgentVersion},
	"category:date_of_service": {`{"mode":"enforce","criteria":[{"id":"p","type":"pii","categories":["date_of_service"],"decision":"deny"}]}`, ExtDetAgentVersion},
}

// TestExternalAgentVersion: a body with an external criterion needs
// ExternalAgentVersion (no node release); one naming an M40 PHI category
// needs ExtDetAgentVersion; a body with neither is unchanged.
func TestExternalAgentVersion(t *testing.T) {
	rows := map[string]bool{}
	for _, r := range agentVersionRows {
		rows[r.name] = true
	}
	for name, u := range extDetUses {
		if !rows[name] {
			t.Errorf("no agent-version row %q", name)
		}
		b, err := DecodeBody([]byte(u.body), 1<<16)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := CompileBody([]byte(u.body), 1<<16); err != nil {
			t.Fatalf("%s: does not compile: %v", name, err)
		}
		if got := RequiredAgentVersion(b); got != u.version {
			t.Errorf("%s: RequiredAgentVersion = %q, want %s", name, got, u.version)
		}
		if uses := RequiredAgentVersionUses(b); !containsStr(uses, name) {
			t.Errorf("%s: uses = %v", name, uses)
		}
		if releasedUnderstands([]byte(u.body)) {
			t.Errorf("%s: a released node handles this body", name)
		}
	}
	// Wave 1 has not shipped either, so waves 1 and 2 share the release that
	// ships wave 2 (1.45.0): wave 1 <= wave 2 < external.
	if ExtDetAgentVersion != "1.45.0" || versionLess(ExtDetAgentVersion, Wave1AgentVersion) || !versionLess(ExtDetAgentVersion, ExternalAgentVersion) {
		t.Fatal("version order: want wave 1 <= wave 2 (1.45.0) < external")
	}
	// Mixed: an external criterion beside an mrn one needs the highest.
	b, err := DecodeBody([]byte(`{"mode":"enforce","criteria":[{"id":"p","type":"pii","categories":["mrn"],"decision":"deny"},{"id":"x","type":"external","definition":"hook","decision":"flag"}]}`), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if got := RequiredAgentVersion(b); got != ExternalAgentVersion {
		t.Errorf("mixed body needs %q, want %s", got, ExternalAgentVersion)
	}
	// Neither: unchanged.
	for _, raw := range []string{
		`{"mode":"enforce","criteria":[{"id":"j","type":"jailbreak","decision":"deny"}]}`,
		`{"mode":"enforce","prefilter":{}}`,
	} {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		if got := RequiredAgentVersion(b); got != "" {
			t.Errorf("%s: RequiredAgentVersion = %q, want empty", raw, got)
		}
	}
	b, err = DecodeBody([]byte(`{"mode":"enforce","criteria":[{"id":"p","type":"pii","categories":["card"],"decision":"deny"}]}`), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if got := RequiredAgentVersion(b); got != Wave1AgentVersion {
		t.Errorf("a wave-1 pii body needs %q, want %s", got, Wave1AgentVersion)
	}
}
