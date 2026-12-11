package boxexec

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins the box executor to the box it is handed
// (doc.go): no file, process, network or SQL import of its own, and no
// observer-internal package but the runner it plugs into (extrun and the two
// packages its Tool rows name) and the remote box client's vocabulary.
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden:  []string{"database/sql", "net", "net/http", "os", "os/exec", "syscall", "github.com/fsnotify/fsnotify"},
		StdlibOnly: true,
		Allowed: []string{
			"github.com/marmutapp/superbased-observer/internal/extrun",
			"github.com/marmutapp/superbased-observer/internal/integration",
			"github.com/marmutapp/superbased-observer/internal/sandboxremote",
			"github.com/marmutapp/superbased-observer/internal/toolresolve",
		},
		Reason: "boxexec runs a driver's program in a box through the Box interface; the box client and the cmd layer do every I/O",
	})
}
