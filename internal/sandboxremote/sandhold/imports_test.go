package sandhold

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Bounded pins the SandHold wire client to the standard
// library, the neutral sandbox vocabulary, the hosted core's contract and
// coder/websocket: no SQL, no process, no watcher, no other Observer
// package (the cmd layer composes it).
func TestPackageImports_Bounded(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden:  []string{"database/sql", "os/exec", "github.com/fsnotify/fsnotify"},
		StdlibOnly: true,
		Allowed: []string{
			"github.com/marmutapp/superbased-observer/internal/sandboxvocab",
			"github.com/marmutapp/superbased-observer/internal/sandboxremote",
			"github.com/coder/websocket",
		},
		Reason: "the SandHold wire client talks only to the node; the cmd layer does every other I/O",
	})
}
