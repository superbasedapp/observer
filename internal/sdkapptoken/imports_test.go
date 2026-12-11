package sdkapptoken

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the package pure.
func TestNoForbiddenImports(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net", "net/http", "os", "os/exec", "github.com/fsnotify/fsnotify"},
		Reason:    "internal/sdkapptoken is the pure app token contract",
	})
}
