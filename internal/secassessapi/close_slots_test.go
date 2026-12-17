package secassessapi

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestStatesAreTheCloseTableStates: the states a check ends in are the ones the
// close table of a newer test reads (secassess.Rerun*), written the same.
func TestStatesAreTheCloseTableStates(t *testing.T) {
	for _, c := range [][2]string{
		{StateFound, secassess.RerunFound},
		{StateClear, secassess.RerunClear},
		{StateNotChecked, secassess.RerunNotChecked},
		{StateSkipped, secassess.RerunSkipped},
		{StateNotApplicable, secassess.RerunNotApplicable},
	} {
		if c[0] != c[1] {
			t.Errorf("the check state %q is %q in the close table", c[0], c[1])
		}
	}
}

// TestCheckSlots: what each check needs, and the words for a slot.
func TestCheckSlots(t *testing.T) {
	rows := []struct {
		check string
		safe  bool
		want  string
	}{
		{CheckNoLogin, true, ""},
		{CheckNoLogin, false, ""},
		{CheckAll, true, ""},
		{CheckBOLA, true, "a,b"},
		{CheckBFLA, true, "a,admin"},
		{CheckBFLA, false, "a"},
	}
	for _, r := range rows {
		if got := strings.Join(CheckSlots(r.check, r.safe), ","); got != r.want {
			t.Errorf("%s (safe %v) needs %q, want %q", r.check, r.safe, got, r.want)
		}
	}
	if SlotWords(SlotB) != "account b" || SlotWords(SlotAdmin) != "the admin account" || SlotWords("zzz") != "an account" {
		t.Error("slot words")
	}
}
