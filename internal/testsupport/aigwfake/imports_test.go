package aigwfake

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins aigwfake to the standard library: a fake org
// server needs only net/http/httptest, and an observer import here could pull
// a production package into every test that uses it.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Reason:     "internal/testsupport/aigwfake is a standard-library test fake",
	})
}
