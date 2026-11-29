package streamguard

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the stream guard pure (CLAUDE.md rule 1,
// structcheck S9): it decides what may be released and never does I/O. The
// gateway calls it only through the S-2 seam.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"os/exec",
		},
		ForbiddenTrees: []string{
			"github.com/marmutapp/superbased-observer/internal/aigateway/gwhttp",
			"github.com/marmutapp/superbased-observer/internal/aigateway/gwstore",
			"github.com/marmutapp/superbased-observer/internal/proxy",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "internal/streamguard is the pure response-guard core behind seam S-2",
	})
}
