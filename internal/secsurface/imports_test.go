package secsurface

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/secsurface pure (CLAUDE.md "Module
// Boundaries" rule 1): it decides, internal/secsurfacenet dials. It may
// name addresses (net, net/netip) but opens nothing: no HTTP, file,
// database, process or fsnotify import, and no store.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net/http/httptest",
			"os",
			"os/exec",
			"io/ioutil",
			"syscall",
			"github.com/fsnotify/fsnotify",
		},
		ForbiddenTrees: []string{
			"github.com/marmutapp/superbased-observer/internal/store",
			"github.com/marmutapp/superbased-observer/internal/secsurfacenet",
		},
		Reason: "internal/secsurface must stay pure: internal/secsurfacenet is the only package that dials",
	})
}
