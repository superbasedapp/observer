package cloudrelaysvc

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoImpureImports pins the pull orchestration free of network, SQL and
// process packages: the network is the injected Remote (the consent-gated
// gateway), the landing the injected Land (the store seam).
func TestNoImpureImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		ForbiddenPrefixes: []string{
			"database/sql",
			"net",
			"os/exec",
			"github.com/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/cloudclient",
			"github.com/marmutapp/superbased-observer/internal/cloudgateway",
			"github.com/marmutapp/superbased-observer/internal/cloudrelayclient",
			"github.com/marmutapp/superbased-observer/internal/store",
		},
		Reason: "cloudrelaysvc orchestrates; its I/O is injected",
	})
}
