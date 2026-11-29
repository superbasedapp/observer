package autoroute

import (
	"reflect"
	"testing"
)

func TestSyntheticTaskSet(t *testing.T) {
	s := Synthetic{N: 200, Seed: 7}
	a, err := s.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.Tasks()
	if !reflect.DeepEqual(a, b) {
		t.Fatal("not deterministic")
	}
	c, _ := Synthetic{N: 200, Seed: 8}.Tasks()
	if reflect.DeepEqual(a, c) {
		t.Fatal("seed ignored")
	}
	hard := 0
	ids := map[string]bool{}
	for _, x := range a {
		if ids[x.ID] {
			t.Fatalf("duplicate id %s", x.ID)
		}
		ids[x.ID] = true
		switch x.Category {
		case "easy":
			if x.Difficulty < 0 || x.Difficulty >= 0.5 {
				t.Fatalf("easy %+v", x)
			}
		case "hard":
			hard++
			if x.Difficulty < 0.5 || x.Difficulty >= 1 {
				t.Fatalf("hard %+v", x)
			}
		default:
			t.Fatalf("category %q", x.Category)
		}
		if CategoryOf(x.Prompt) != x.Category {
			t.Fatalf("prompt %q does not carry its category", x.Prompt)
		}
	}
	if hard < 70 || hard > 130 {
		t.Fatalf("hard share %d of 200 at 0.5", hard)
	}
	allHard, _ := Synthetic{N: 20, Seed: 1, HardShare: 1}.Tasks()
	for _, x := range allHard {
		if x.Category != "hard" {
			t.Fatalf("share 1: %+v", x)
		}
	}
	if _, err := (Synthetic{}).Tasks(); err == nil {
		t.Fatal("N 0")
	}
	if s.Name() != "synthetic" || s.Name() == RouterArenaName || s.Licence() == "" {
		t.Fatal("identity")
	}
	var _ TaskSet = s
}

func TestCategoryOf(t *testing.T) {
	for in, want := range map[string]string{
		"task 1 (category easy): x": "easy",
		"(category hard)":           "hard",
		"no tag":                    "",
		"(category unterminated":    "",
		`{"messages":[{"content":"gwbench synthetic task syn-0001 (category hard): reply"}]}`: "hard",
	} {
		if got := CategoryOf(in); got != want {
			t.Errorf("CategoryOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScriptedJudge(t *testing.T) {
	j := ScriptedJudge{Skill: map[string]float64{"frontier": 0.9, "small": 0.6}}
	for _, tc := range []struct {
		d     float64
		model string
		ok    bool
		want  bool
	}{
		{0.3, "small", true, true},
		{0.6, "small", true, false},
		{0.85, "frontier", true, true},
		{0.95, "frontier", true, false},
		{0.1, "frontier", false, false}, // a failed call never passes
		{0.1, "unknown", true, false},   // a model with no script never passes
	} {
		if got := j.Pass(Task{Difficulty: tc.d}, Answer{Model: tc.model, OK: tc.ok}); got != tc.want {
			t.Errorf("Pass(d=%v, %s, ok=%v) = %v", tc.d, tc.model, tc.ok, got)
		}
	}
}
