package cloudcapture

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/cloudcapture pure (CLAUDE.md
// "Module Boundaries" rule 1): the org server's routes and the CLI hand it
// plain values.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"os",
			"os/exec",
			"github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			"github.com/marmutapp/superbased-observer/internal/shiptoken",
		},
		Reason: "internal/cloudcapture must stay pure",
	})
}
