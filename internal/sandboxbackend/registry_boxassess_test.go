package sandboxbackend

import (
	"slices"
	"testing"

	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestBoxAssessRowsAreRemoteAndCanBeNetworkNone pins the declaration of the
// BoxAssess column: a row that claims any duty is a remote row that can make a box
// with no network, and a row that claims a read-back claims both, since the box
// assessment refuses a row that reports one without the other. The zero value (every
// row but the ones that declare it) claims nothing.
func TestBoxAssessRowsAreRemoteAndCanBeNetworkNone(t *testing.T) {
	claiming := 0
	for _, id := range IDs() {
		row, _ := Get(id)
		b := row.BoxAssess
		if b == (BoxAssess{}) {
			continue
		}
		claiming++
		if row.Iso.Location != vocab.LocationRemote {
			t.Errorf("%s: declares BoxAssess but is not a remote row", id)
		}
		if !slices.Contains(row.Net.Egress, vocab.TierNone) {
			t.Errorf("%s: declares BoxAssess but cannot make a box with no network", id)
		}
		if b.NetReadBack != b.IsoReadBack {
			t.Errorf("%s: declares one read-back without the other", id)
		}
		if !b.Exec || !b.Upload {
			t.Errorf("%s: declares a box assessment duty without exec and upload", id)
		}
	}
	if claiming == 0 {
		t.Fatal("no row declares the box assessment duties")
	}
}
