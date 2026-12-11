package sandboxroute

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins the route table pure (CLAUDE.md Module
// Boundaries #1): the org server, the sandbox service and the resolver are
// the caller's.
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden:  []string{"database/sql", "net/http", "net", "os", "os/exec", "syscall", "github.com/fsnotify/fsnotify"},
		StdlibOnly: true,
		Reason:     "the model-route table is pure; the org server, the sandbox service and the resolver are injected",
	})
}
