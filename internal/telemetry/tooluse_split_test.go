package telemetry

import (
	"reflect"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// TestSplitToolUseCount: an hour's tool_use count above the contract's
// per-event maximum is split over several events, each within it, with
// nothing lost; a single event over the maximum would make the server
// refuse the whole batch (finding 3 of the TEL-S10 review).
func TestSplitToolUseCount(t *testing.T) {
	limit := contract.MaxToolUseCount
	for _, tc := range []struct {
		n    int
		want []int
	}{
		{1, []int{1}},
		{limit, []int{limit}},
		{limit + 1, []int{limit, 1}},
		{2*limit + 7, []int{limit, limit, 7}},
	} {
		got := splitToolUseCount(tc.n)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitToolUseCount(%d) = %v, want %v", tc.n, got, tc.want)
		}
		sum := 0
		for _, p := range got {
			if p < 1 || p > limit {
				t.Errorf("part %d out of the contract's range", p)
			}
			sum += p
		}
		if sum != tc.n {
			t.Errorf("parts of %d sum to %d", tc.n, sum)
		}
	}
}
