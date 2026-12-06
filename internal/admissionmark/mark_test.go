package admissionmark

import "testing"

func TestFold(t *testing.T) {
	cases := []struct {
		name string
		in   []Verdict
		want *Mark
	}{
		{"none", nil, nil},
		{"single allow", []Verdict{{"allow", "", "enforce"}}, &Mark{Decision: "allow", Mode: "enforce", Count: 1}},
		{"deny beats allow", []Verdict{{"allow", "", "enforce"}, {"deny", "topics", "enforce"}}, &Mark{Decision: "deny", CriterionID: "topics", Mode: "enforce", Count: 2}},
		{"ask beats flag", []Verdict{{"flag", "a", "observe"}, {"ask", "b", "observe"}}, &Mark{Decision: "ask", CriterionID: "b", Mode: "observe", Count: 2}},
		{"tie keeps first", []Verdict{{"deny", "new", "enforce"}, {"deny", "old", "enforce"}}, &Mark{Decision: "deny", CriterionID: "new", Mode: "enforce", Count: 2}},
		{"known beats unknown", []Verdict{{"weird", "x", ""}, {"allow", "", "observe"}}, &Mark{Decision: "allow", Mode: "observe", Count: 2}},
		{"redact beats flag", []Verdict{{"flag", "a", "enforce"}, {"redact", "pii", "enforce"}}, &Mark{Decision: "redact", CriterionID: "pii", Mode: "enforce", Count: 2}},
		{"only unknown kept", []Verdict{{"weird", "x", ""}}, &Mark{Decision: "weird", CriterionID: "x", Count: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Fold(c.in)
			if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
				t.Fatalf("Fold = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestRank(t *testing.T) {
	order := []string{"", "allow", "flag", "redact", "ask", "deny"}
	for i := 1; i < len(order); i++ {
		if Rank(order[i]) <= Rank(order[i-1]) {
			t.Fatalf("Rank(%q)=%d not above Rank(%q)=%d", order[i], Rank(order[i]), order[i-1], Rank(order[i-1]))
		}
	}
}

func TestFoldByTrace(t *testing.T) {
	ids := []string{"t1", "", "t1", "t2"}
	vs := []Verdict{{"allow", "", "enforce"}, {"deny", "x", "enforce"}, {"deny", "c", "enforce"}, {"flag", "f", "observe"}}
	got := FoldByTrace(ids, vs)
	if len(got) != 2 {
		t.Fatalf("got %d traces, want 2", len(got))
	}
	if got["t1"].Decision != "deny" || got["t1"].CriterionID != "c" || got["t1"].Count != 2 {
		t.Fatalf("t1 = %+v", got["t1"])
	}
	if got["t2"].Decision != "flag" {
		t.Fatalf("t2 = %+v", got["t2"])
	}
}

// TestFoldModeTieBreak (v1.49 round 3, r2 output review S2): verdicts are
// passed newest first. An enforced deny followed by a newer observed deny
// used to read "observe" (nothing refused); at an equal decision enforce
// wins under both orders.
func TestFoldModeTieBreak(t *testing.T) {
	newerObserve := []Verdict{{"deny", "would", "observe"}, {"deny", "did", "enforce"}}
	want := Mark{Decision: "deny", CriterionID: "did", Mode: "enforce", Count: 2}
	for name, order := range map[string]Order{"input": InputOrder, "output": OutputOrder} {
		if got := FoldBy(newerObserve, order); got == nil || *got != want {
			t.Errorf("%s: FoldBy = %+v, want %+v", name, got, want)
		}
	}
}

// TestFoldOutputOrder is OutputOrder, one case per rule: what happened to
// the answer ranks first, then the decision, then the mode.
func TestFoldOutputOrder(t *testing.T) {
	cases := []struct {
		name string
		in   []Verdict
		want Mark
	}{
		{"enforced redact beats an observed deny", []Verdict{{"deny", "would", "observe"}, {"redact", "pii", "enforce"}}, Mark{Decision: "redact", CriterionID: "pii", Mode: "enforce", Count: 2}},
		{"enforced deny beats an enforced redact", []Verdict{{"redact", "pii", "enforce"}, {"deny", "leak", "enforce"}}, Mark{Decision: "deny", CriterionID: "leak", Mode: "enforce", Count: 2}},
		{"an observed deny beats an enforced flag", []Verdict{{"flag", "f", "enforce"}, {"deny", "would", "observe"}}, Mark{Decision: "deny", CriterionID: "would", Mode: "observe", Count: 2}},
		{"an observed deny beats an observed redact", []Verdict{{"redact", "r", "observe"}, {"deny", "would", "observe"}}, Mark{Decision: "deny", CriterionID: "would", Mode: "observe", Count: 2}},
		{"newest wins a full tie", []Verdict{{"deny", "new", "enforce"}, {"deny", "old", "enforce"}}, Mark{Decision: "deny", CriterionID: "new", Mode: "enforce", Count: 2}},
	}
	for _, c := range cases {
		if got := FoldBy(c.in, OutputOrder); got == nil || *got != c.want {
			t.Errorf("%s: FoldBy = %+v, want %+v", c.name, got, c.want)
		}
	}
	// The input order keeps the decision first: an observed deny (would
	// block) still outranks an enforced redact for a request.
	if got := Fold([]Verdict{{"redact", "pii", "enforce"}, {"deny", "would", "observe"}}); got.Decision != "deny" {
		t.Errorf("input fold = %+v, want the would-block deny", got)
	}
}
