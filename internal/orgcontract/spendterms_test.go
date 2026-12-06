package orgcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSpendFiguresOneVocabulary pins the lead decision on CV3-36: a meter's
// still-open holds are "held now" (held_usd / held_tokens), and the name
// reserved_usd is never used for them, because on the Calls tab reserved_usd
// is the hold placed for one call, kept after it settles.
func TestSpendFiguresOneVocabulary(t *testing.T) {
	f := NewSpendFigures(4, 3, 400, 300, 100, 1000)
	if f.HeldUSD != 3 || f.CommittedUSD != 7 || *f.RemainingUSD != 93 || f.HeldTokens != 300 || f.CommittedTokens != 700 || *f.RemainingTokens != 300 {
		t.Fatalf("figures = %+v", f)
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"settled_usd":4`, `"held_usd":3`, `"committed_usd":7`, `"remaining_usd":93`, `"held_tokens":300`} {
		if !strings.Contains(s, want) {
			t.Errorf("json %s lacks %s", s, want)
		}
	}
	if strings.Contains(s, "reserved") {
		t.Errorf("a meter's open holds must not be named reserved: %s", s)
	}
	// Negative inputs count as zero; no cap means no remaining.
	g := NewSpendFigures(-1, -2, -3, -4, 0, 0)
	if g.SettledUSD != 0 || g.HeldUSD != 0 || g.RemainingUSD != nil || g.RemainingTokens != nil {
		t.Fatalf("clamped = %+v", g)
	}
}
