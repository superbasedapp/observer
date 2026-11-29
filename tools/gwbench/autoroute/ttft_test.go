package autoroute

import "testing"

func TestSwitchAfter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		served []string
		k      int
		n      int
		to     string
		ok     bool
	}{
		{"immediate", []string{"b", "b", "b"}, 3, 0, "b", true},
		{"after three", []string{"a", "a", "a", "b", "b", "b", "b", "b"}, 5, 3, "b", true},
		{"a flap restarts the run", []string{"a", "b", "a", "b", "b", "b", "b", "b"}, 5, 3, "b", true},
		{"an error breaks the run", []string{"a", "b", "", "b", "b"}, 2, 3, "b", true},
		{"never settled", []string{"a", "b", "b", "a", "b"}, 3, 5, "", false},
		{"never moved", []string{"a", "a"}, 1, 2, "", false},
		{"k below one is one", []string{"a", "c"}, 0, 1, "c", true},
		{"several others count", []string{"a", "b", "c", "b"}, 3, 1, "b", true},
	} {
		n, to, ok := SwitchAfter(tc.served, "a", tc.k)
		if n != tc.n || to != tc.to || ok != tc.ok {
			t.Errorf("%s: got (%d, %q, %v), want (%d, %q, %v)", tc.name, n, to, ok, tc.n, tc.to, tc.ok)
		}
	}
}

func TestEWMASwitchReference(t *testing.T) {
	for _, tc := range []struct {
		alpha, before, after, other float64
		want                        int
	}{
		// 300 - 280*0.8^1 = 76 > 60.
		{0.2, 20, 300, 60, 1},
		// 100 - 80*0.8^n > 60  <=>  0.8^n < 0.5  <=>  n >= 4 (0.8^3 = 0.512).
		{0.2, 20, 100, 60, 4},
		// alpha 1: one sample is the whole estimate.
		{1, 20, 100, 60, 1},
		{0.2, 20, 60, 60, -1}, // never moves: equal
		{0.2, 20, 50, 60, -1}, // never moves: still faster
		{0.2, 70, 100, 60, 0}, // already slower than the alternative
		{0, 20, 100, 60, -1},  // no weight
		{1.5, 20, 100, 60, -1},
	} {
		if got := EWMASwitchReference(tc.alpha, tc.before, tc.after, tc.other); got != tc.want {
			t.Errorf("EWMASwitchReference(%v, %v, %v, %v) = %d, want %d", tc.alpha, tc.before, tc.after, tc.other, got, tc.want)
		}
	}
}

func TestComputeTTFT(t *testing.T) {
	var reps []ArmRepeat
	for r := 1; r <= 5; r++ {
		reps = append(reps,
			NewSampleRepeat("auto", r, []float64{22, 21, 25, 23, 40}, 5),
			NewSampleRepeat("direct", r, []float64{21, 20, 24, 22, 38}, 6),
		)
	}
	ref := 4
	shifts := []ShiftRepeat{
		{Repeat: 1, From: "a", SwitchAfter: 4, Switched: true, Reference: &ref},
		{Repeat: 2, From: "a", SwitchAfter: 5, Switched: true, Reference: &ref},
		{Repeat: 3, From: "a", SwitchAfter: 100, Switched: false, Reference: &ref},
	}
	res := ComputeTTFT("D5", "auto", "direct", 5, reps, shifts)
	if !near(res.AutoP50Ms.Point, 23) || !near(res.DirectP50Ms.Point, 22) || !near(res.AutoP99Ms.Point, 40) {
		t.Fatalf("ttft %+v %+v %+v", res.AutoP50Ms, res.DirectP50Ms, res.AutoP99Ms)
	}
	if res.AddedP50Ms == nil || !near(res.AddedP50Ms.Point, 1) || !near(res.AddedP99Ms.Point, 2) {
		t.Fatalf("added %+v %+v", res.AddedP50Ms, res.AddedP99Ms)
	}
	if res.Repeats[1].OK != 5 || res.Repeats[1].Sent != 6 {
		t.Fatalf("sample repeat %+v", res.Repeats[1])
	}
	if res.Switched != 2 || !near(res.SwitchAfter.Point, 4.5) || res.SwitchAfter.N != 2 || res.ReferenceMed != 4 {
		t.Fatalf("shift %+v %v", res.SwitchAfter, res.ReferenceMed)
	}
	if len(res.Deviations) != 0 {
		t.Fatalf("deviations %v", res.Deviations)
	}
	if r := NewSampleRepeat("auto", 1, nil, 3); r.Valid || r.OK != 0 || r.Sent != 3 {
		t.Fatalf("empty repeat %+v", r)
	}
}
