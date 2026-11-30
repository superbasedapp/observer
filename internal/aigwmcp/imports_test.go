package aigwmcp

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/aigwmcp pure: the host injects the
// network call (Deps.Open over internal/orgclient).
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"os/exec",
			"github.com/marmutapp/superbased-observer/internal/orgclient",
			"github.com/marmutapp/superbased-observer/internal/keystore",
			"github.com/marmutapp/superbased-observer/internal/mcp",
		},
		Reason: "internal/aigwmcp must stay pure",
	})
}
