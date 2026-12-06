package docextract

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/docextract pure (CLAUDE.md module
// rule 1): it parses untrusted documents on the AI gateway's request path
// and must never reach a store, the network or a file watcher, nor run a
// process.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net",
			"os/exec",
			"os",
			"plugin",
			"unsafe",
			"github.com/fsnotify/fsnotify",
		},
		Reason: "internal/docextract must stay pure: it parses untrusted input",
	})
}
