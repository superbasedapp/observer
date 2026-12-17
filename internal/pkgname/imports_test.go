package pkgname

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/pkgname pure: it folds strings and
// nothing else.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "os/exec", "github.com/fsnotify/fsnotify"},
		Reason:    "internal/pkgname must stay pure",
	})
}
