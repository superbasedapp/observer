package ledgerofrecord

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/ledgerofrecord pure (CLAUDE.md module
// boundaries rule 1, plan rule 1): the store, the rail handler and the guard
// hand it plain values.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/store",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
		},
		Reason: "internal/ledgerofrecord must stay pure",
	})
}
