package cefvendor

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestImportsNothing pins the package as a leaf of constants: the pure
// export packages that share it (guard/export admits no other observer
// package, secexport only the standard library) must not reach anything
// through it.
func TestImportsNothing(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Reason:    "internal/cefvendor is a constants leaf shared by pure export packages",
	})
}

// TestVendorIsTheLowercaseBrand: the brand is lowercase "superbased".
func TestVendorIsTheLowercaseBrand(t *testing.T) {
	if Vendor != "superbased" {
		t.Fatalf("Vendor = %q, want superbased", Vendor)
	}
}
