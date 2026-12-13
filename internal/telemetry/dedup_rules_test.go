package telemetry

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// TestDerivedEventDedupRules pins the dedup rule table (TEL-S10), one case
// per event a derive pass stages: only batch_meta is windowed, and the
// hourly counters are exactly tool_use, token_use and error.
func TestDerivedEventDedupRules(t *testing.T) {
	for _, tc := range []struct {
		event   string
		rule    dedupRule
		counter bool
	}{
		{contract.EventSessionStart, dedupDurable, false},
		{contract.EventSessionEnd, dedupDurable, false},
		{contract.EventToolUse, dedupDurable, true},
		{contract.EventTokenUse, dedupDurable, true},
		{contract.EventError, dedupDurable, true},
		{contract.EventDayActive, dedupDurable, false},
		{contract.EventPromptCycle, dedupDurable, false},
		{contract.EventBatchMeta, dedupWindowed, false},
	} {
		if got := dedupFor(tc.event); got != tc.rule {
			t.Errorf("%s: rule %d, want %d", tc.event, got, tc.rule)
		}
		isCounter := false
		for _, e := range derivedEventNames(func(_ dedupRule, counter bool) bool { return counter }) {
			isCounter = isCounter || e == tc.event
		}
		if isCounter != tc.counter {
			t.Errorf("%s: counter %v, want %v", tc.event, isCounter, tc.counter)
		}
	}
	if len(derivedEvents) != 8 {
		t.Errorf("derivedEvents has %d rows; a new derived event needs a row here and a case above", len(derivedEvents))
	}
}
