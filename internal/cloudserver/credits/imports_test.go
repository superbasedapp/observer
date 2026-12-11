package credits

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the package pure: no SQL, no HTTP, no clock
// source of its own beyond the time type.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed:   []string{"crypto/sha256", "encoding/hex", "fmt", "math", "net/netip", "regexp", "strings", "time"},
		Reason:    "credits decides; the store writes and the API answers",
	})
}
