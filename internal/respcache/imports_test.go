package respcache

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins respcache pure (CLAUDE.md rule 1, structcheck
// S9): the store, the sealer and the embedder are injected.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"net/http",
			"database/sql",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/proxy",
		},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/aigateway/",
			"github.com/marmutapp/superbased-observer/internal/orgserver/",
		},
		Reason: "internal/respcache is the response cache's pure core: I/O is injected",
	})
}
