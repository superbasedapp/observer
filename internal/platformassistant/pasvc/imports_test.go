package pasvc

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoSQLOrNetworkImports pins the composition package to wiring: the SQL
// is pastore's (the ledger comes in as an interface), the dial is the harness
// bridge's, and the only file it reads is the sidecar's dial token.
func TestNoSQLOrNetworkImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "os/exec"},
		ForbiddenTrees: []string{
			"github.com/fsnotify/fsnotify",
			"github.com/jackc/pgx",
		},
		Reason: "internal/platformassistant/pasvc composes the meter; SQL and network live behind its injected seams",
	})
}
