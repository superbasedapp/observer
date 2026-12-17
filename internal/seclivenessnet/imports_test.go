package seclivenessnet

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the package's import boundary (structcheck S9).
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		ForbiddenTrees: []string{
			"database/sql",
			"os/exec",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/config",
			"github.com/marmutapp/superbased-observer/internal/store",
			"github.com/marmutapp/superbased-observer/internal/orgserver",
		},
		Reason: "internal/seclivenessnet is a declared network lane (tests/invariant/egress_lanes_test.go): it may use net/http but no SQL, subprocess or file-watching code and none of the store, config or org-server layers",
	})
}
