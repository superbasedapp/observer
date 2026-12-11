package forkmigrations

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestEmbedOnlyImports pins the package to its embedded SQL: it is the cloud service's fork migration lineage,
// and the runner that applies it owns every database and file call.
func TestEmbedOnlyImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed:   []string{"embed"},
		Reason:    "a fork migration lineage is embedded SQL only",
	})
}
