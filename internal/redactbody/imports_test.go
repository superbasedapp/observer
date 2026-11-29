package redactbody

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the package pure (CLAUDE.md module rule 1,
// structcheck S9): it rewrites a body it is handed, and reaches no store, no
// network and no file watcher.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "github.com/fsnotify/fsnotify"},
		Reason:    "internal/redactbody is the pure body rewrite of an admission redaction",
	})
}
