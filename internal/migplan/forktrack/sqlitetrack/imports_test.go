package sqlitetrack

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestBoundedImports pins the SQLite seam of the fork lineage to a closed
// allow-list: database/sql over migplan and forktrack, with no network,
// subprocess or driver of its own (the caller opens the database).
func TestBoundedImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed: []string{
			"context",
			"database/sql",
			"fmt",
			"io/fs",
			"strconv",
			"github.com/marmutapp/superbased-observer/internal/migplan",
			"github.com/marmutapp/superbased-observer/internal/migplan/forktrack",
		},
		Reason: "sqlitetrack is the fork ledger's one SQL seam",
	})
}
