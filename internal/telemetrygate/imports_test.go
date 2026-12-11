package telemetrygate

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/telemetrygate pure: the caller
// gathers every fact (environment, config, receipt files, the credential
// store) and the table only decides.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"os",
			"os/exec",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/config",
			"github.com/marmutapp/superbased-observer/internal/cloudgateway",
			"github.com/marmutapp/superbased-observer/internal/cloudclient",
			"github.com/marmutapp/superbased-observer/internal/cloudcred",
		},
		Reason: "internal/telemetrygate must stay pure: it decides from facts the caller gathered",
	})
}
