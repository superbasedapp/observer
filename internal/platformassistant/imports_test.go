package platformassistant

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoIOImports pins the decision package free of I/O: the SQL is
// pastore's, the wiring pasvc's.
func TestNoIOImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "os", "os/exec"},
		ForbiddenTrees: []string{
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
			"github.com/jackc/pgx",
		},
		Reason: "internal/platformassistant holds the decisions only",
	})
}
