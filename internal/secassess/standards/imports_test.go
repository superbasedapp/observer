package standards

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Pure pins the standards tables to the standard library
// and to data and string work (CLAUDE.md module rule 1): no database, network,
// subprocess, file watcher or other observer package. The embedded licence
// texts and extract arrive through the embed package, not the filesystem.
func TestPackageImports_Pure(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		StdlibOnly: true,
		Forbidden: []string{
			"database/sql", "net", "net/http", "net/http/httptest", "crypto/tls", "os", "os/exec",
			"io/ioutil", "io/fs", "syscall", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Reason:            "standards holds pinned tables and shipped notices; it reads and writes nothing",
	})
}
