package cloudrelay

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoImpureImports pins the relay core pure: no SQL, no network, no
// process, no filesystem watch, no logging (CLAUDE.md module rule 1).
func TestNoImpureImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		ForbiddenPrefixes: []string{
			"database/sql",
			"net",
			"os/exec",
			"fsnotify",
			"log/slog",
			"github.com/fsnotify",
			"github.com/jackc",
			"modernc.org/sqlite",
		},
		Reason: "cloudrelay is the pure relay core; I/O lives in its callers",
	})
}
