//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// TestNoAdoptableRowHasABoxPolicy keeps re-adopt off for any row whose
// launches carry a box policy (boxPolicy: the SandHold row's org host list,
// strict network and isolation floor). hostedAdoptCheck does not judge that
// policy again at adopt yet: the check was deferred from v1.49.1 because no
// such row is adoptable (SH1 round-3 review item 1; SH3 round-4 review
// section 4 has the rules it needs). Turning Reattach or GuestReattach on
// for such a row must come with that check, or an adopt would skip the
// organization's box policy.
func TestNoAdoptableRowHasABoxPolicy(t *testing.T) {
	for id, reg := range hostedVendorRegs {
		if reg.boxPolicy == nil {
			continue
		}
		v, ok := sandboxremote.VendorFor(id)
		if !ok {
			t.Fatalf("%s: registered with a box policy but has no vendor row", id)
		}
		if v.Reattach || v.GuestReattach {
			t.Errorf("%s: Reattach %v, GuestReattach %v on a row with a box policy; add the box-policy check to hostedAdoptCheck first", id, v.Reattach, v.GuestReattach)
		}
	}
}
