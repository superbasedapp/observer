package scanroot

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/scanroot pure: its callers resolve
// the folder, find the git root and list the projects.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "github.com/fsnotify/fsnotify", "os", "os/exec"},
		Reason:    "internal/scanroot must stay pure",
	})
}
