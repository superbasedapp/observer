package settingsnap

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins settingsnap pure: the org server imports it
// to validate what it stores, so it must not pull in the node's config,
// storage or network packages.
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"os",
			"os/exec",
			"io/fs",
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
		},
		Custom: func(_, p string) string {
			if strings.HasPrefix(p, "github.com/marmutapp/superbased-observer/internal/") {
				return "settingsnap imports no observer package"
			}
			return ""
		},
		Reason: "settingsnap is pure",
	})
}
