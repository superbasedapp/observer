package secaffected

import (
	"strings"
	"testing"
)

func list(side string, attrs ...string) Verdict {
	v := Verdict{Schema: VerdictSchema, Packet: "GHSA-2222-3333-4444." + side, Reviewer: side, Outcome: OutcomeList}
	for _, a := range attrs {
		v.Imports = append(v.Imports, Import{Attribute: a, Modules: []string{"pkg"}})
	}
	return v
}

func other(side string, o Outcome, reason string) Verdict {
	return Verdict{Schema: VerdictSchema, Packet: "GHSA-2222-3333-4444." + side, Reviewer: side, Outcome: o, Reason: reason}
}

// TestCombine walks the combination table: an outcome only where two
// reviews agree, a third only on disagreement, and the bar after.
func TestCombine(t *testing.T) {
	c := func(v Verdict) *Verdict { return &v }
	cases := []struct {
		name    string
		a, b    Verdict
		c       *Verdict
		surface int
		rule    string
		want    Outcome
		reason  string
		third   bool
	}{
		{"same list", list("a", "parse", "URI.parse"), list("b", "URI.parse", "parse"), nil, 40, "a_and_b_agree", OutcomeList, "", false},
		{"lists share half", list("a", "parse"), list("b", "parse", "build"), nil, 40, "a_and_b_near_agree", OutcomeList, "", false},
		{"lists share less than half, no third yet", list("a", "parse"), list("b", "parse", "build", "emit"), nil, 40, "third_needed", "", "", true},
		{"third near-agrees with b", list("a", "parse"), list("b", "parse", "build", "emit"), c(list("c", "build", "emit")), 40, "lists_near_agree", OutcomeList, "", false},
		{"one says too broad, two lists near-agree", other("a", OutcomeNoUsefulList, "too_broad"), list("b", "p1", "p2", "p3"), c(list("c", "p1", "p2")), 40, "lists_near_agree", OutcomeList, "", false},
		{"two lists far apart", list("a", "parse"), list("b", "build", "emit"), c(other("c", OutcomeNoUsefulList, "too_broad")), 40, "no_two_agree", OutcomeCouldNotTell, "reviewers_disagree", false},
		{"three different", list("a", "parse"), other("b", OutcomeNoUsefulList, "application"), c(other("c", OutcomeCouldNotTell, "reviewer_unsure")), 40, "no_two_agree", OutcomeCouldNotTell, "reviewers_disagree", false},
		{"agree no list, reasons differ", other("a", OutcomeNoUsefulList, "too_broad"), other("b", OutcomeNoUsefulList, "application"), nil, 40, "a_and_b_agree", OutcomeNoUsefulList, "application", false},
		{"agreed list past the bar", list("a", "a1", "a2", "a3"), list("b", "a3", "a2", "a1"), nil, 5, "a_and_b_agree+bar", OutcomeNoUsefulList, "too_broad", false},
		{"tiny surface keeps the list", list("a", "a1", "a2"), list("b", "a1", "a2"), nil, 3, "a_and_b_agree", OutcomeList, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ApplyBar(Combine(tc.a, tc.b, tc.c), tc.surface)
			if d.Rule != tc.rule || d.Outcome != tc.want || d.Reason != tc.reason || d.NeedThird != tc.third {
				t.Fatalf("got %+v", d)
			}
		})
	}
}

// TestDecodeRefuses: a node never takes a record that could hide a finding
// (an outcome outside the closed set) or one whose source is not credited.
func TestDecodeRefuses(t *testing.T) {
	ok := Record{
		ID: "GHSA-2222-3333-4444", Ecosystem: "npm", Package: "pkg", Outcome: OutcomeList, Method: MethodFixCommit,
		Imports: []Import{{Attribute: "parse", Modules: []string{"pkg"}}}, Reviews: 2, AdvisoryModified: "2026-12-01T00:00:00Z", Sources: []string{"ghsa"},
	}
	raw, err := Encode("2026-12-15T00:00:00Z", []Record{ok})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(raw); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	for name, edit := range map[string]func(string) string{
		"not_affected outcome": func(s string) string { return strings.Replace(s, `"outcome": "list"`, `"outcome": "not_affected"`, 1) },
		"uncredited source":    func(s string) string { return strings.Replace(s, `"id": "ghsa"`, `"id": "other"`, 1) },
		"list of one review":   func(s string) string { return strings.Replace(s, `"reviews": 2`, `"reviews": 1`, 1) },
	} {
		if _, err := Decode([]byte(edit(string(raw)))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestNearListKeepsOnlyEntriesTwoName: the entries of a near-agreed list
// are the ones at least two reviewers named.
func TestNearListKeepsOnlyEntriesTwoName(t *testing.T) {
	d := Combine(list("a", "parse"), list("b", "parse", "build", "emit"), func() *Verdict { v := list("c", "build", "emit", "extra"); return &v }())
	var got []string
	for _, im := range d.Imports {
		got = append(got, im.Attribute)
	}
	if strings.Join(got, ",") != "build,emit,parse" {
		t.Fatalf("entries %v, want build,emit,parse", got)
	}
}
