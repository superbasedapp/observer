package engine

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the guard engine pure (CLAUDE.md rule 1,
// structcheck S9): it decides what may be released and never does I/O, and
// it imports no internal/aigateway package, so the node binary can link it
// without the gateway (TestComponentsPackageFence).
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
			"github.com/marmutapp/superbased-observer/internal/obs",
		},
		Reason: "internal/streamguard/engine is the pure guard core the AI gateway and the node's app lane share: it names no gateway or node type",
	})
}
