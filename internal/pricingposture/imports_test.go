package pricingposture

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPricingPostureImportsStayPure pins the package pure: every surface must
// reach the same answer from the same facts.
func TestPricingPostureImportsStayPure(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net/http", "os/exec", "github.com/fsnotify/fsnotify",
			"github.com/marmutapp/superbased-observer/internal/store",
			"github.com/marmutapp/superbased-observer/internal/orgclient",
			"github.com/marmutapp/superbased-observer/internal/intelligence/cost",
		},
		Reason: "this package describes facts the caller read; it reads nothing itself",
	})
}
