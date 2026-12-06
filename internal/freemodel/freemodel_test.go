package freemodel

import (
	"encoding/json"
	"os"
	"testing"
)

// TestDeclaredAndNamed walks testdata/named.json, the case table web2's
// freeNamed (web2/src/lib/pricingRates.ts) is pinned to as well.
func TestDeclaredAndNamed(t *testing.T) {
	raw, err := os.ReadFile("testdata/named.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			ID       string `json:"id"`
			Declared bool   `json:"declared"`
			Named    bool   `json:"named"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range file.Cases {
		if got := Declared(c.ID); got != c.Declared {
			t.Errorf("Declared(%q) = %v, want %v", c.ID, got, c.Declared)
		}
		if got := Named(c.ID); got != c.Named {
			t.Errorf("Named(%q) = %v, want %v", c.ID, got, c.Named)
		}
	}
}
