package tunnelpipe

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins tunnelpipe to connections and time: no
// HTTP, file system, process or database, and no other internal package.
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "net/http/httputil", "os", "os/exec", "github.com/fsnotify/fsnotify"},
		Custom: func(_, p string) string {
			if strings.HasPrefix(p, "github.com/marmutapp/superbased-observer/internal/") {
				return "tunnelpipe imports no internal package"
			}
			return ""
		},
		Reason: "tunnelpipe only copies bytes between two connections",
	})
}
