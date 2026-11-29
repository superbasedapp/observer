package wire

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the decoders pure (CLAUDE.md rule 1, structcheck
// S9) and free of internal/aigateway, which imports this package for its
// decoded-text marker scan.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"os/exec",
		},
		ForbiddenTrees: []string{
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/proxy",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "internal/streamguard/wire is the pure decoder core and sits below internal/aigateway",
	})
}
