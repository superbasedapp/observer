package sandboxremote

import (
	"strings"
	"testing"
)

// TestSpendCapLineKeptAlive (lead review 2026-12-07, item 2): a kept-alive
// box's consent states its first grant, its whole life and whether a daily
// cap applies, never the 60-minute timeout of a box created with it; a row
// whose box gets its whole timeout keeps its sentence. The new fact binds
// the digest only when set, so the other rows' records still verify.
func TestSpendCapLineKeptAlive(t *testing.T) {
	plain := ConsentFacts{Provider: VendorE2B, MaxRunMinutes: 60, DailyBoxMinutes: 240}
	if got := SpendCapLine("E2B", plain); got != "each box stops after at most 60 minutes, sooner when less is left of this machine's own cap of 240 box-minutes a day on E2B" {
		t.Errorf("plain row: %q", got)
	}
	for _, tc := range []struct {
		name  string
		f     ConsentFacts
		wants []string
		not   []string
	}{
		{"no daily cap", ConsentFacts{MaxRunMinutes: 1440, KeepAliveMinutes: 15}, []string{"starts with 15 minutes", "at most 1440 minutes in all", "within 15 minutes", "no daily cap applies on SandHold"}, []string{"60 minutes", "240"}},
		{"a pin and a daily cap", ConsentFacts{MaxRunMinutes: 30, DailyBoxMinutes: 600, KeepAliveMinutes: 15}, []string{"at most 30 minutes in all", "cap of 600 box-minutes a day on SandHold"}, []string{"no daily cap"}},
	} {
		got := SpendCapLine("SandHold", tc.f)
		for _, w := range tc.wants {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", tc.name, got, w)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q says %q", tc.name, got, w)
			}
		}
	}
	if ConsentDigest(plain) == ConsentDigest(ConsentFacts{Provider: VendorE2B, MaxRunMinutes: 60, DailyBoxMinutes: 240, KeepAliveMinutes: 15}) {
		t.Error("the keep-alive grant does not bind the digest")
	}
	before := ConsentDigest(plain)
	plain.KeepAliveMinutes = 0
	if ConsentDigest(plain) != before {
		t.Error("an unset keep-alive changed the digest of a record that predates it")
	}
}
