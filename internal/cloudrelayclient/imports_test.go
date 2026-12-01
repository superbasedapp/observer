package cloudrelayclient

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestImports pins the relay pull lane's boundary (structcheck S9): an HTTP
// client over the relay core and nothing else of Observer's, never a store,
// a process, a file watcher or a credential store (the Signer is injected),
// and never the server side of the relay.
func TestImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden:         []string{"database/sql", "os/exec", "github.com/fsnotify/fsnotify"},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/", "modernc.org/sqlite", "github.com/jackc"},
		Except:            []string{"github.com/marmutapp/superbased-observer/internal/cloudrelay"},
		Reason:            "cloudrelayclient is the node's relay pull lane: HTTP over the pure relay core, with the credential injected",
	})
}
