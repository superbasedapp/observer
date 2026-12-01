package cloudrelayship

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestImports pins the relay ship lane's boundary (structcheck S9): it seals
// with the relay core and posts the sealed frame, and imports nothing else of
// Observer's but the cloudsession seam it implements: no store, no process,
// no file watcher, never the server side of the relay.
func TestImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden:         []string{"database/sql", "os/exec", "github.com/fsnotify/fsnotify"},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/", "modernc.org/sqlite", "github.com/jackc"},
		Except: []string{
			"github.com/marmutapp/superbased-observer/internal/cloudrelay",
			"github.com/marmutapp/superbased-observer/internal/cloudsession",
		},
		Reason: "cloudrelayship is the VM side of the sealed relay: seal with the relay core, then one HTTP post",
	})
}
