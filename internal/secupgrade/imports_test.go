package secupgrade

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Pure pins secupgrade pure (CLAUDE.md rule 1): the
// dashboard and the CLI read the project and run the sandbox; this package
// only plans and judges.
func TestPackageImports_Pure(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net/http", "os", "os/exec", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/internal/"},
		Reason:            "secupgrade plans and judges from plain values; its callers do the I/O",
	})
}
