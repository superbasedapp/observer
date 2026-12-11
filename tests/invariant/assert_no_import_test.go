package invariant

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// assertNoImport fails if any non-test .go file in pkgDir imports forbidden
// or a package below it. It runs on importpin, the shared scanner: every
// import literal is decoded (a raw-string literal cannot slip past) and a
// scan that finds no file fails instead of passing vacuously. It lived in
// aggregate_test.go until the aggregate rail was retired in v1.49.1.
func assertNoImport(t *testing.T, pkgDir, forbidden string) {
	t.Helper()
	importpin.Check(t, importpin.Spec{
		Dirs:           []string{pkgDir},
		ForbiddenTrees: []string{forbidden},
	})
}
