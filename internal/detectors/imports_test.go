package detectors

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins detectors as a pure decision package (CLAUDE.md
// rule 1, structcheck S9): no SQL, HTTP or file watching. The network side is
// internal/detectors/detectorsnet; the store and routes are
// internal/orgserver/gwdetectors; the engine is internal/obs/admission.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"net/http",
			"database/sql",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/proxy",
			"github.com/marmutapp/superbased-observer/internal/store",
		},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/proxy/",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
			"github.com/marmutapp/superbased-observer/internal/obs",
			"github.com/marmutapp/superbased-observer/internal/detectors/detectorsnet",
		},
		Reason: "internal/detectors is the pure external-detector core: I/O is injected",
	})
}
