package webhooksign

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestImportsStayPure pins the signer free of I/O (CLAUDE.md "Module
// Boundaries" rule 1): its callers deliver and store, it only computes.
func TestImportsStayPure(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		ForbiddenTrees: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"os/exec",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "internal/webhooksign is pure; the evaluator delivers and stores",
	})
}
