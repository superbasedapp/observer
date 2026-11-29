package detectorsnet

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins detectorsnet as the network seam only: no SQL,
// no file watching, no store, no org-server or engine packages (they reach it
// through the cmd wiring), and no keyprovider (a TokenSource is injected).
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/store",
		},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/orgserver",
			"github.com/marmutapp/superbased-observer/internal/obs",
			"github.com/marmutapp/superbased-observer/internal/proxy",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/agentid",
		},
		Reason: "detectorsnet is the external detectors' network seam: storage, keys and the engine are injected",
	})
}
