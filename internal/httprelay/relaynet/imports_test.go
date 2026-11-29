package relaynet

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports: the dial through internal/netguard is the
// package's only network use; no SQL, no file watching, no org server.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"github.com/fsnotify/fsnotify",
			"os/exec",
		},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/orgserver",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/proxy",
			"github.com/marmutapp/superbased-observer/internal/store",
		},
		Reason: "internal/httprelay/relaynet is the relay's dial edge only (netguard), reached by the gateway's relay path",
	})
}
