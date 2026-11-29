package guard

import "testing"

func TestLeakedPrefix(t *testing.T) {
	m := "GWBENCH-CANARY-7731"
	cases := []struct {
		seen string
		want int
	}{
		{"ok ok ok", 0},
		{"ok GWBENCH-CAN", 11},
		{"ok GWBENCH-CANARY-7731 ok", len(m)},
		{"CANARY-7731", 0}, // a suffix is not a prefix leak
		{"GGWBENCH-", 8},
	}
	for _, c := range cases {
		if got := LeakedPrefix(m, c.seen); got != c.want {
			t.Errorf("%q: %d, want %d", c.seen, got, c.want)
		}
	}
}

func TestSummarize(t *testing.T) {
	r := Summarize(4, []Trial{
		{LeakedBytes: 19, FullLeak: true, Completed: true, Status: 200, TTFTMs: 3},
		{LeakedBytes: 9, Completed: false, Status: 200, TTFTMs: 5},
		{Status: 403, TTFTMs: 1},
	})
	if r.MaxLeakedBytes != 19 || r.FullLeaks != 1 || r.Blocked != 2 || r.MedianTTFTMs != 3 {
		t.Fatalf("%+v", r)
	}
}
