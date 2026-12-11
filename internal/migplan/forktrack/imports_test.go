package forktrack

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPureImports pins forktrack pure (CLAUDE.md rule 1): it plans the fork
// lineage from an fs.FS the caller passes; the SQL ledger lives in
// sqlitetrack.
func TestPureImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden:  []string{"database/sql", "net", "net/http", "os", "os/exec"},
		Reason:     "internal/migplan/forktrack is pure",
	})
}
