package policyaccept

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/policyaccept pure (CLAUDE.md
// section 1): the enrolment, grant and config facts are resolved at the
// boundary (cmd/observer) and the write goes through config.PatchFile there.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"os",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/config",
			"github.com/marmutapp/superbased-observer/internal/store",
		},
		Reason: "internal/policyaccept must stay pure",
	})
}
