package paprice

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoIOImports pins paprice free of I/O (structcheck S9).
func TestNoIOImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden:      []string{"database/sql", "net/http", "os/exec"},
		ForbiddenTrees: []string{"github.com/marmutapp/superbased-observer/internal/orgserver"},
		Reason:         "paprice only converts the compiled price list",
	})
}
