package availcompose

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// The assistant section (wave 4 lane W4-ASSIST-B): one platform-wide row of
// the free setup assistant's settings, the staff's kill switch among them.

func assistantInput(value string) Input {
	return Input{Section: SectionAssistant, Key: PlatformKey, Value: []byte(value), Reason: "R-FB-4 rollout", Author: "staff:a"}
}

// TestAssistantInputRules: the row is platform-wide, decodes strictly, and
// must run on the R-FB-4 defaults.
func TestAssistantInputRules(t *testing.T) {
	t.Parallel()
	good := []string{
		`{"enabled":false}`,
		`{"questions_per_month":10,"org_daily_usd":0.25}`,
		`{"effort":"high","default_agent":"pi","global_daily_usd":20,"turns_in_flight":1,"max_output_tokens":4096,"max_rounds":8}`,
		// A priced model on an eligible provider, its worst case within the
		// raised cap.
		`{"provider":"anthropic","model":"claude-opus-5-5","harness":"pi","org_daily_usd":6,"global_daily_usd":50}`,
		// The harness is checked for shape here; whether a host may run it
		// is its gateway's report, checked by the staff API.
		`{"harness":"codex"}`,
	}
	for _, v := range good {
		if err := ValidateInput(SectionAssistant, PlatformKey, []byte(v)); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	bad := []struct{ key, value string }{
		{"00000000-0000-4000-8000-000000000001", `{"enabled":false}`},    // not platform-wide
		{PlatformKey, `{"enabled":false,"api_key":"x"}`},                 // unknown field: no credential ever
		{PlatformKey, `{"model":"claude-opus-5-5"}`},                     // opus's worst case passes the default $0.50 org cap
		{PlatformKey, `{"model":"no-such-model-xyz"}`},                   // a model the price list does not price
		{PlatformKey, `{"provider":"local","model":"claude-haiku-5-5"}`}, // a loopback provider is never eligible
		{PlatformKey, `{"provider":"anthropic"}`},                        // a provider without its model
		{PlatformKey, `{"harness":"pi","default_agent":"codex"}`},        // two different harnesses
		{PlatformKey, `{"max_rounds":64,"max_output_tokens":128000}`},    // one turn's worst case over the org daily cap
		{PlatformKey, `{}`}, // carries no setting
		{PlatformKey, `{"effort":"extreme"}`},
		{PlatformKey, `{"org_daily_usd":50}`}, // above the default global cap
		{PlatformKey, `{"questions_per_month":-1}`},
	}
	for _, tc := range bad {
		if err := ValidateInput(SectionAssistant, tc.key, []byte(tc.value)); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s %s: %v, want ErrInvalidInput", tc.key, tc.value, err)
		}
	}
}

// TestAssistantComposeAndDiff: the row lands in the body with its reason
// and author, the diff names it, and a body without it encodes with no
// assistant key at all (an older host's bytes are unchanged).
func TestAssistantComposeAndDiff(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	without, err := Compose(goodInputs(), at)
	if err != nil || len(without.Problems) > 0 {
		t.Fatalf("compose: %v %v", err, without.Problems)
	}
	if bytes.Contains(without.JSON, []byte(`"assistant"`)) {
		t.Fatalf("a body without the row carries the key: %s", without.JSON)
	}
	with, err := Compose(append(goodInputs(), assistantInput(`{"enabled":false}`)), at)
	if err != nil || len(with.Problems) > 0 {
		t.Fatalf("compose: %v %v", err, with.Problems)
	}
	a := with.Body.Assistant
	if a == nil || a.Enabled == nil || *a.Enabled || a.Reason != "R-FB-4 rollout" || a.Author != "staff:a" {
		t.Fatalf("assistant row = %+v", a)
	}
	got, err := DecodeBody(with.JSON)
	if err != nil || got.Assistant == nil || *got.Assistant.Enabled {
		t.Fatalf("round trip: %v %+v", err, got.Assistant)
	}
	changes := Diff(&without.Body, &with.Body)
	if len(changes) != 1 || changes[0].Section != SectionAssistant || changes[0].Key != PlatformKey || changes[0].Kind != ChangeAdded {
		t.Fatalf("diff = %+v", changes)
	}
	two, err := Compose(append(goodInputs(), assistantInput(`{"enabled":false}`), assistantInput(`{"max_rounds":4}`)), at)
	if err != nil || len(two.Problems) == 0 {
		t.Fatalf("a second assistant row composed: %v %+v", err, two.Problems)
	}
}
