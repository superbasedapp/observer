package hashchain

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImportsBounded pins the purity rule: no database/sql, net/http,
// fsnotify or os, and no other package of this module (every chain user
// depends on this package, never the reverse).
func TestPackageImportsBounded(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		ForbiddenTrees: []string{"database/sql", "net/http", "github.com/fsnotify/fsnotify", "os", "github.com/marmutapp/superbased-observer/internal"},
		Reason:         "internal/hashchain is pure",
	})
}
