package secverify

import (
	"context"
	"testing"
)

// TestEngineNotCheckedIsNeverClean: an engine the policy requires that was
// not supplied, did not finish, or was supplied and finished decides the
// verdict through the whole Verify path, and only the last can pass.
func TestEngineNotCheckedIsNeverClean(t *testing.T) {
	n, p := build(change{"A", "app/app.py", []string{"print(1)"}})
	ran := EngineRun{Checked: true, Files: 1}
	cases := []struct {
		name    string
		engines map[string]EngineRun
		want    Verdict
	}{
		{"no driver dir", nil, VerdictUnknown},
		{"one engine did not finish", map[string]EngineRun{EngineOpengrep: ran, EngineTrivy: {Note: "the head run did not complete"}}, VerdictUnknown},
		{"one engine missing", map[string]EngineRun{EngineOpengrep: ran}, VerdictUnknown},
		{"both finished, nothing new", map[string]EngineRun{EngineOpengrep: ran, EngineTrivy: ran}, VerdictPass},
		{"a new high Trivy finding", map[string]EngineRun{EngineOpengrep: ran, EngineTrivy: {Checked: true, Files: 1, New: []EngineFinding{
			{RuleID: "AWS-0107", Path: "infra/sg.tf", Line: 10, Category: CategoryIaC, Severity: SeverityHigh, Confidence: ConfidenceMedium, Key: "k"},
		}}}, VerdictFail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol := DefaultPolicy()
			pol.Require = append(pol.Require, EngineOpengrep, EngineTrivy)
			rep := Verify(context.Background(), Request{Policy: pol, Base: "b", Head: "h", NameStatus: n, Patch: p, Engines: c.engines}, nil)
			if rep.Verdict != c.want {
				t.Fatalf("verdict %s (%s: %s), want %s", rep.Verdict, rep.Rule, rep.Reason, c.want)
			}
		})
	}
}

// TestNewEngineFindingsSubtractsTheBase: a finding the base already had is
// not new, even on another line, and a second copy of it at the head is.
func TestNewEngineFindingsSubtractsTheBase(t *testing.T) {
	old := EngineFinding{RuleID: "r", Path: "a.py", Line: 3, Key: "k1"}
	moved := EngineFinding{RuleID: "r", Path: "a.py", Line: 9, Key: "k1"}
	added := EngineFinding{RuleID: "r", Path: "a.py", Line: 12, Key: "k2"}
	got := NewEngineFindings([]EngineFinding{moved, added, {RuleID: "r", Path: "a.py", Line: 20, Key: "k1"}}, []EngineFinding{old})
	if len(got) != 2 || got[0].Key != "k2" || got[1].Line != 20 {
		t.Fatalf("new findings %+v, want k2 and the second k1", got)
	}
}

// TestRequireSuppliedEngines: a policy that named no require list requires
// the engines once they are supplied; one that named its list keeps it.
func TestRequireSuppliedEngines(t *testing.T) {
	named, err := ParsePolicy([]byte("version = 1\nrequire = [\"secrets\"]\n"), SourceProtected)
	if err != nil {
		t.Fatal(err)
	}
	unnamed, err := ParsePolicy([]byte("version = 1\n"), SourceProtected)
	if err != nil {
		t.Fatal(err)
	}
	has := func(p Policy, id string) bool {
		for _, r := range p.Require {
			if r == id {
				return true
			}
		}
		return false
	}
	if has(RequireSuppliedEngines(DefaultPolicy(), false), EngineTrivy) {
		t.Error("engines required without --driver-dir")
	}
	if !has(RequireSuppliedEngines(DefaultPolicy(), true), EngineTrivy) || !has(RequireSuppliedEngines(unnamed, true), EngineOpengrep) {
		t.Error("a policy with no require list does not require the supplied engines")
	}
	if has(RequireSuppliedEngines(named, true), EngineOpengrep) {
		t.Error("a policy's own require list was extended")
	}
}
