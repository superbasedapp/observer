package sectriage

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/sectriage pure (CLAUDE.md "Module
// Boundaries" rule 1): the file read, the judge call and the record are the
// caller's.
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
		Reason: "internal/sectriage must stay pure: the caller reads files, calls the judge and records the run",
	})
}
