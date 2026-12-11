package zenpass

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins zenpass PURE: no network, file system,
// process or database, and no other internal package.
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net", "net/http", "net/http/httputil", "os", "os/exec", "github.com/fsnotify/fsnotify"},
		Custom: func(_, p string) string {
			if strings.HasPrefix(p, "github.com/marmutapp/superbased-observer/internal/") {
				return "zenpass imports no internal package"
			}
			return ""
		},
		Reason: "zenpass is pure",
	})
}
