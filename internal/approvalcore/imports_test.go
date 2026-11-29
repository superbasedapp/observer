package approvalcore

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports pins the package pure (CLAUDE.md module rule 1): no
// SQL, no HTTP, no fsnotify, and no internal/mcpgw, internal/obs or
// internal/aigateway package (component packages a core package may not
// reach, TestComponentsPackageFence).
func TestPackageImports(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net/http", "github.com/fsnotify/fsnotify"},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/mcpgw",
			"github.com/marmutapp/superbased-observer/internal/obs",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "approvalcore is the pure app approvals core; stores and HTTP are its callers' (doc.go Imports)",
	})
}
