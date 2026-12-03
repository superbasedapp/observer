package modelsampling

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestImports_StdlibOnly pins modelsampling as a pure leaf (CLAUDE.md module
// rule 1): the standard library and nothing else, so the pure packages that
// ask it a question (secassess, detectors) can import it without a boundary
// exception for anything heavier.
func TestImports_StdlibOnly(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden:  []string{"net", "net/http", "database/sql", "os", "os/exec"},
		Reason:     "internal/modelsampling is a pure model-id table: no I/O, no observer package",
	})
}
