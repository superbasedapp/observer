package providerfacts

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports pins providerfacts to data: it imports nothing that
// reaches a network, a database or a process, so the cloud staff console
// can read it without a new egress lane.
func TestPackageImports(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"net", "net/http", "database/sql", "os/exec", "github.com/fsnotify/fsnotify"},
		ForbiddenTrees: []string{
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "providerfacts is the disclosure's data table only; the cloud staff console imports it, so it must build in the public tree (no internal/orgserver import)",
	})
}
