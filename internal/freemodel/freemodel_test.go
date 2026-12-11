package freemodel

import (
	"encoding/json"
	"os"
	"testing"
)

// sharedCases is the case table web2's freeNamed (web2/src/lib/pricingRates.ts,
// a copy of Named) is pinned to as well, so the two cannot drift.
const sharedCases = "testdata/named.json"

// sharedCase is one row of sharedCases. Rule names the rule row the case
// covers ("" for a case no rule matches).
type sharedCase struct {
	ID       string `json:"id"`
	Declared bool   `json:"declared"`
	Named    bool   `json:"named"`
	Rule     string `json:"rule"`
}

func loadSharedCases(t *testing.T) []sharedCase {
	t.Helper()
	raw, err := os.ReadFile(sharedCases)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []sharedCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	return file.Cases
}

// TestDeclaredAndNamed walks testdata/named.json, the case table web2's
// freeNamed (web2/src/lib/pricingRates.ts) is pinned to as well.
func TestDeclaredAndNamed(t *testing.T) {
	for _, c := range loadSharedCases(t) {
		if got := Declared(c.ID); got != c.Declared {
			t.Errorf("Declared(%q) = %v, want %v", c.ID, got, c.Declared)
		}
		if got := Named(c.ID); got != c.Named {
			t.Errorf("Named(%q) = %v, want %v", c.ID, got, c.Named)
		}
	}
}

// TestEveryRuleHasASharedCase (v1.49.1, from the round-4 gateway lane): a
// rule row added here without a case in the shared table would let web2's
// copy miss it unnoticed, so every row needs a case that names it and that
// it matches. A case naming no current rule is stale and fails too.
func TestEveryRuleHasASharedCase(t *testing.T) {
	cases := loadSharedCases(t)
	rules := append(append([]rule{}, declaredRules...), namedRules...)
	known := map[string]bool{}
	for _, r := range rules {
		known[r.name] = true
		found := false
		for _, c := range cases {
			if c.Rule == r.name && r.match(normalize(c.ID)) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("rule %q has no case in %s", r.name, sharedCases)
		}
	}
	for _, c := range cases {
		if c.Rule != "" && !known[c.Rule] {
			t.Errorf("case %q names rule %q, which is no rule row", c.ID, c.Rule)
		}
	}
}
