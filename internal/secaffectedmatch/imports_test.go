package secaffectedmatch

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the matcher pure (CLAUDE.md "Module
// Boundaries" rule 1): the files and their parse results are handed in.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"os",
			"os/exec",
			"io/ioutil",
			"io/fs",
			"path/filepath",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/codeintel",
			"github.com/marmutapp/superbased-observer/internal/codeintel/parse",
			"github.com/marmutapp/superbased-observer/internal/codeintel/parse/treesitter",
		},
		Reason: "internal/secaffectedmatch must stay pure and outside code intelligence: files and parses are injected (internal/secaffectedparse)",
	})
}
