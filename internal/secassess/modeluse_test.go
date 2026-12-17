package secassess

import (
	"strings"
	"testing"
)

func turns(spec ...string) []ModelTurn {
	var out []ModelTurn
	for _, s := range spec {
		model, kind, _ := strings.Cut(s, ":")
		t := ModelTurn{Model: model, StopReason: "end_turn", HTTPStatus: 200}
		switch kind {
		case "refusal":
			t.StopReason = "refusal"
		case "safety":
			t.HTTPStatus, t.ErrorMessage, t.StopReason = 400, "Request blocked by our safeguards", ""
		case "ratelimit":
			t.HTTPStatus, t.ErrorClass, t.StopReason = 429, "rate_limit_error", ""
		}
		out = append(out, t)
	}
	return out
}

func TestReadModelUse(t *testing.T) {
	cases := []struct {
		name         string
		turns        []ModelTurn
		efforts      []EffortCount
		wantNil      bool
		wantTop      string
		wantStops    int
		wantFallback *ModelFallback
		wantEffort   string
	}{
		{name: "nothing recorded is nil, never no fallback", wantNil: true},
		{name: "one model, no stop", turns: turns("opus-5-5", "opus-5-5"), wantTop: "opus-5-5"},
		{
			name:         "refusal then an older model does the work (the benchmark's runs)",
			turns:        turns("opus-5-5:refusal", "opus-4-8", "opus-4-8", "opus-4-8"),
			wantTop:      "opus-4-8",
			wantStops:    1,
			wantFallback: &ModelFallback{From: "opus-5-5", To: "opus-4-8", Why: StopWhyRefusal},
		},
		{
			name:         "a safety stop by status and words",
			turns:        turns("opus-5-5", "opus-5-5:safety", "opus-4-8", "opus-4-8"),
			wantTop:      "opus-4-8",
			wantStops:    1,
			wantFallback: &ModelFallback{From: "opus-5-5", To: "opus-4-8", Why: StopWhySafety},
		},
		{
			name:      "the same model carries on after a stop: no fallback",
			turns:     turns("opus-5-5", "opus-5-5:refusal", "opus-5-5", "opus-5-5"),
			wantTop:   "opus-5-5",
			wantStops: 1,
		},
		{
			name:      "a few side calls to a small model after a stop are not a replacement",
			turns:     turns("opus-5-5", "opus-5-5:refusal", "haiku-4-5", "opus-5-5", "opus-5-5", "opus-5-5"),
			wantTop:   "opus-5-5",
			wantStops: 1,
		},
		{
			name:    "a rate limit is an error, not a stop",
			turns:   turns("opus-5-5", "opus-5-5:ratelimit", "opus-5-5"),
			wantTop: "opus-5-5",
		},
		{
			name:         "a stop with a record that names no model uses the first answering model",
			turns:        turns("opus-5-5", ":refusal", "opus-4-8", "opus-4-8"),
			wantTop:      "opus-4-8",
			wantStops:    1,
			wantFallback: &ModelFallback{From: "opus-5-5", To: "opus-4-8", Why: StopWhyRefusal},
		},
		{
			name:      "a stop with nothing after it is a stop and no fallback",
			turns:     turns("opus-5-5", "opus-5-5:refusal"),
			wantTop:   "opus-5-5",
			wantStops: 1,
		},
		{
			name:       "effort alone is a record; the most used level leads",
			efforts:    []EffortCount{{Level: "low", Actions: 2}, {Level: "medium", Actions: 40}, {Level: "", Actions: 9}},
			wantEffort: "medium",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := ReadModelUse(c.turns, c.efforts)
			if c.wantNil {
				if u != nil {
					t.Fatalf("got %+v, want nil", u)
				}
				return
			}
			if u == nil {
				t.Fatal("got nil")
			}
			if c.wantTop != "" && (len(u.Models) == 0 || u.Models[0].Model != c.wantTop) {
				t.Errorf("models %+v, want %s first", u.Models, c.wantTop)
			}
			if u.Stops != c.wantStops {
				t.Errorf("stops %d, want %d", u.Stops, c.wantStops)
			}
			switch {
			case c.wantFallback == nil && u.Fallback != nil:
				t.Errorf("unexpected fallback %+v", u.Fallback)
			case c.wantFallback != nil && (u.Fallback == nil || *u.Fallback != *c.wantFallback):
				t.Errorf("fallback %+v, want %+v", u.Fallback, c.wantFallback)
			}
			if u.Effort != c.wantEffort {
				t.Errorf("effort %q, want %q", u.Effort, c.wantEffort)
			}
		})
	}
}

// TestModelUseLinesSayFallbackPlainly: a fallback is named in a sentence of its
// own, with both models, and a stop that changed nothing is said as such.
func TestModelUseLinesSayFallbackPlainly(t *testing.T) {
	u := ReadModelUse(turns("opus-5-5:refusal", "opus-4-8", "opus-4-8"), []EffortCount{{Level: "medium", Actions: 5}})
	text := strings.Join(ModelUseLines(u), "\n")
	for _, want := range []string{"opus-4-8 (2 turns)", "Effort level recorded most often: medium.", "replaced opus-5-5 with opus-4-8", "not by the model that was chosen"} {
		if !strings.Contains(text, want) {
			t.Errorf("lines lack %q:\n%s", want, text)
		}
	}
	same := ReadModelUse(turns("opus-5-5", "opus-5-5:refusal", "opus-5-5"), nil)
	if got := strings.Join(ModelUseLines(same), "\n"); !strings.Contains(got, "the same model carried on") || strings.Contains(got, "replaced") {
		t.Errorf("a stop with no replacement reads %q", got)
	}
	if ModelUseLines(nil) != nil {
		t.Error("a nil use gives lines")
	}
	// Every stop kind has words.
	for _, r := range turnStopRows {
		if ModelFallbackWords[r.Why] == "" {
			t.Errorf("stop kind %s has no words", r.Why)
		}
	}
}

// TestModelUseSurvivesTheDisplayRedaction: the model names are keys, not text
// the secret scrubber may rewrite, and the report carries the use into the
// exports.
func TestModelUseSurvivesTheDisplayRedaction(t *testing.T) {
	u := ReadModelUse(turns("claude-opus-5-5:refusal", "claude-opus-4-8"), []EffortCount{{Level: "medium", Actions: 3}})
	res := Result{Report: Report{ModelUse: u}}
	out, _ := RedactResult(res, func(s string) string { return "X" })
	got := out.Report.ModelUse
	if got == nil || got.Models[0].Model != "claude-opus-4-8" || got.Fallback == nil || got.Fallback.From != "claude-opus-5-5" || got.Effort != "medium" {
		t.Errorf("the redaction changed the model use: %+v", got)
	}
}

// TestValidateCarriesTheModelUse: the caller's reading of the stored turns goes
// to the report as given, and is carried even when the file is refused, because
// it says nothing about the file.
func TestValidateCarriesTheModelUse(t *testing.T) {
	o := optsFor(ContractPentest)
	o.ModelUse = ReadModelUse(turns("opus-5-5:refusal", "opus-4-8", "opus-4-8"), nil)
	for name, data := range map[string][]byte{"a refused file": []byte("{nope")} {
		res := Validate(data, o)
		if res.Report.ModelUse == nil || res.Report.ModelUse.Fallback == nil || res.Report.ModelUse.Fallback.To != "opus-4-8" {
			t.Errorf("%s: the report lost the model use: %+v", name, res.Report.ModelUse)
		}
	}
	if res := Validate([]byte("{nope"), optsFor(ContractPentest)); res.Report.ModelUse != nil {
		t.Errorf("a validation with no record invented one: %+v", res.Report.ModelUse)
	}
}

// TestModelUseLinesSayEffortNotRecorded: models known and no effort level means
// the run's own hooks did not reach Observer. The lines say so, and that it is
// unknown rather than low; a recorded level replaces the sentence; with no
// models there is nothing to say about effort.
func TestModelUseLinesSayEffortNotRecorded(t *testing.T) {
	none := ReadModelUse([]ModelTurn{{Model: "opus-5-5"}}, nil)
	text := strings.Join(ModelUseLines(none), "\n")
	if !strings.Contains(text, EffortNotRecordedWords) || !strings.Contains(EffortNotRecordedWords, "unknown (not low)") {
		t.Errorf("no effort recorded: %q", text)
	}
	if strings.ContainsAny(EffortNotRecordedWords, "\u2013\u2014") {
		t.Errorf("a dash in %q", EffortNotRecordedWords)
	}
	with := ReadModelUse([]ModelTurn{{Model: "opus-5-5"}}, []EffortCount{{Level: "high", Actions: 4}})
	text = strings.Join(ModelUseLines(with), "\n")
	if !strings.Contains(text, "Effort level recorded most often: high.") || strings.Contains(text, "not recorded") {
		t.Errorf("effort recorded: %q", text)
	}
	if got := strings.Join(ModelUseLines(&ModelUse{Stops: 1}), "\n"); strings.Contains(got, "Effort level") {
		t.Errorf("no models: %q", got)
	}
}
