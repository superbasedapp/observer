package webscan

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestStdlibImports pins webscan to the standard library: it reads web app
// sources from disk, with no network, SQL or subprocess.
func TestStdlibImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden:  []string{"database/sql", "net", "net/http", "os/exec"},
		Reason:     "internal/webscan only reads source files",
	})
}
