package autoroute

import (
	"reflect"
	"testing"
)

func TestOrderRotatesPerRepeat(t *testing.T) {
	arms := []string{"direct", "group", "auto"}
	for _, tc := range []struct {
		repeat int
		want   []string
	}{
		{1, []string{"direct", "group", "auto"}},
		{2, []string{"group", "auto", "direct"}},
		{3, []string{"auto", "direct", "group"}},
		{4, []string{"direct", "group", "auto"}},
		{0, []string{"auto", "direct", "group"}},
	} {
		if got := Order(arms, tc.repeat); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Order(rep %d) = %v, want %v", tc.repeat, got, tc.want)
		}
	}
	if Order(nil, 3) != nil {
		t.Error("Order(nil)")
	}
	// Order never aliases the caller's slice.
	o := Order(arms, 2)
	o[0] = "x"
	if arms[1] != "group" {
		t.Fatal("Order aliased its input")
	}
}

func TestPlanBalancesPositions(t *testing.T) {
	arms := []string{"direct", "group", "auto"}
	steps := Plan(arms, 6)
	if len(steps) != 18 {
		t.Fatalf("%d steps", len(steps))
	}
	// Every arm runs once per repeat, and in each position exactly twice over
	// six repeats.
	pos := map[string]map[int]int{}
	for i, s := range steps {
		if s.Repeat != i/3+1 {
			t.Fatalf("step %d repeat %d", i, s.Repeat)
		}
		if pos[s.Arm] == nil {
			pos[s.Arm] = map[int]int{}
		}
		pos[s.Arm][i%3]++
	}
	for a, p := range pos {
		for k := 0; k < 3; k++ {
			if p[k] != 2 {
				t.Errorf("arm %s position %d: %d times", a, k, p[k])
			}
		}
	}
}

func TestAlternate(t *testing.T) {
	got := Alternate([]string{"auto", "direct"}, 3, 2)
	want := []string{"direct", "auto", "direct", "auto", "direct", "auto"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if n := len(Alternate([]string{"a", "b"}, 0, 1)); n != 0 {
		t.Fatalf("perArm 0: %d", n)
	}
}
