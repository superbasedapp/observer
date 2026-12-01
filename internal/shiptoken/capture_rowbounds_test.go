package shiptoken

import (
	"math"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestClaimedRowOutOfBounds (review round 1, finding 9): one row per bound.
func TestClaimedRowOutOfBounds(t *testing.T) {
	tu := func(mut func(*orgcontract.TokenUsageRow)) orgcontract.PushEnvelope {
		r := orgcontract.TokenUsageRow{InputTokens: 1000, OutputTokens: 500, EstimatedCostUSD: 0.5}
		mut(&r)
		return orgcontract.PushEnvelope{TokenUsage: []orgcontract.TokenUsageRow{r}}
	}
	at := func(mut func(*orgcontract.APITurnRow)) orgcontract.PushEnvelope {
		r := orgcontract.APITurnRow{InputTokens: 1000, OutputTokens: 500, CostUSD: 0.5}
		mut(&r)
		return orgcontract.PushEnvelope{APITurns: []orgcontract.APITurnRow{r}}
	}
	for _, c := range []struct {
		name string
		env  orgcontract.PushEnvelope
		out  bool
	}{
		{"ordinary token row", tu(func(*orgcontract.TokenUsageRow) {}), false},
		{"at the cost bound", tu(func(r *orgcontract.TokenUsageRow) { r.EstimatedCostUSD = MaxClaimedRowCostUSD }), false},
		{"over the cost bound", tu(func(r *orgcontract.TokenUsageRow) { r.EstimatedCostUSD = MaxClaimedRowCostUSD + 0.01 }), true},
		{"negative cost", tu(func(r *orgcontract.TokenUsageRow) { r.EstimatedCostUSD = -1 }), true},
		{"NaN cost", tu(func(r *orgcontract.TokenUsageRow) { r.EstimatedCostUSD = math.NaN() }), true},
		{"token sum over the bound", tu(func(r *orgcontract.TokenUsageRow) {
			r.InputTokens, r.CacheReadTokens = MaxClaimedRowTokens/2, MaxClaimedRowTokens/2+1
		}), true},
		{"negative tokens", tu(func(r *orgcontract.TokenUsageRow) { r.OutputTokens = -5 }), true},
		{"ordinary proxy turn", at(func(*orgcontract.APITurnRow) {}), false},
		{"proxy turn over the cost bound", at(func(r *orgcontract.APITurnRow) { r.CostUSD = 1e6 }), true},
		{"proxy turn over the token bound", at(func(r *orgcontract.APITurnRow) { r.CacheCreationTokens = MaxClaimedRowTokens + 1 }), true},
	} {
		if got := ClaimedRowOutOfBounds(c.env); got != c.out {
			t.Errorf("%s: %v, want %v", c.name, got, c.out)
		}
	}
}
