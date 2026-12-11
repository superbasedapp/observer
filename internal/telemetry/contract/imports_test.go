package contract

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPureImports pins the wire contract pure: event names, tiers and their
// validation, shared by the node and the reporter, with no I/O.
func TestPureImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden:  []string{"database/sql", "net", "net/http", "os", "os/exec"},
		Reason:     "internal/telemetry/contract is pure",
	})
}
