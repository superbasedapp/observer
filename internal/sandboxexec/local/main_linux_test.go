//go:build linux

package local

import (
	"os"
	"testing"

	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
)

// TestMain offers the runner's trampoline exactly as a production binary
// does (first thing in main), so the real-process tests run with the
// per-process caps applied before exec.
func TestMain(m *testing.M) {
	if code, ok := extrunhost.TrampolineDispatch(os.Args); ok {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
