package pastore

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoNetworkImports pins the store seam to SQL: no network, no files.
func TestNoNetworkImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden:      []string{"net/http", "os", "os/exec"},
		ForbiddenTrees: []string{"github.com/fsnotify/fsnotify"},
		Reason:         "internal/platformassistant/pastore is the SQL seam only",
	})
}
