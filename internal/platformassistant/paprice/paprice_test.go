package paprice

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
)

// TestLookupPricesFromTheList: a listed model resolves with its list
// prices; an unknown one and a family guess do not.
func TestLookupPricesFromTheList(t *testing.T) {
	t.Parallel()
	p, ok := Lookup("claude-opus-5-5")
	if !ok || p.InPerMTok <= 0 || p.OutPerMTok <= 0 {
		t.Fatalf("claude-opus-5-5 = %+v %v", p, ok)
	}
	if _, ok := Lookup("no-such-model-xyz"); ok {
		t.Fatal("an unknown model must not be priced")
	}
	if _, ok := Lookup("claude-opus-5-5-not-a-real-suffix"); ok {
		t.Fatal("a family-prefix guess must not price a model")
	}
	if len(Models()) == 0 {
		t.Fatal("the snapshot lists no model")
	}
}

// TestFromPricing: the long-context tier becomes a threshold and the
// larger ratio; no tier is no threshold.
func TestFromPricing(t *testing.T) {
	t.Parallel()
	got := FromPricing(cost.Pricing{
		Input: 2, Output: 10, CacheRead: 0.2, CacheCreation: 2.5,
		LongContextThreshold: 200_000, LongContextInput: 4, LongContextOutput: 15,
	})
	if got.LongContextTokens != 200_000 || got.LongContextFactor != 2 || got.CacheWritePerMTok != 2.5 {
		t.Fatalf("%+v", got)
	}
	if flat := FromPricing(cost.Pricing{Input: 1, Output: 2}); flat.LongContextTokens != 0 || flat.LongContextFactor != 1 {
		t.Fatalf("%+v", flat)
	}
}
