package secattest

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/secattest pure: the bundles reach it
// as bytes from internal/secfeed/online (the security.online lane).
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net",
			"os/exec",
			"github.com/fsnotify/fsnotify",
			"github.com/sigstore/sigstore-go/pkg/tuf",
		},
		Reason: "internal/secattest verifies bytes it is handed; it fetches nothing",
	})
}
