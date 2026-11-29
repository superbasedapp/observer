package httprelay

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the relay core pure (CLAUDE.md "Module
// Boundaries" rule 1): standard library only, and none of net/http,
// database/sql, os/exec or a file watcher. The dialer is relaynet's; the
// store and the request path are their own packages.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net",
			"os/exec",
			"github.com/fsnotify/fsnotify",
		},
		Reason: "internal/httprelay is the relay's pure decision core: plain values in, plain values out",
	})
}
