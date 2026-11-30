package aigwadmin

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/aigwadmin pure (CLAUDE.md section 1):
// the network call is internal/orgclient's, injected as a Caller.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"os/exec",
			"github.com/marmutapp/superbased-observer/internal/orgclient",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "internal/aigwadmin must stay pure",
	})
}
