package secaffected

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/secaffected pure (CLAUDE.md "Module
// Boundaries" rule 1): a node's matcher will import it, so it opens no
// file, connection or process of its own.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net",
			"os",
			"os/exec",
			"io/ioutil",
			"github.com/fsnotify/fsnotify",
		},
		Reason: "internal/secaffected must stay pure: the feed and the review files are read by the caller",
	})
}
