package secrecord

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Pure pins secrecord to byte and string work (CLAUDE.md
// module rule 1): no database, network, subprocess, filesystem, raw socket,
// file watcher or other observer package. Frames, times and redaction rules
// are handed in; the lines to write are handed back.
func TestPackageImports_Pure(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net", "net/http", "net/http/httptest", "crypto/tls", "os", "os/exec",
			"io/ioutil", "io/fs", "syscall", "golang.org/x/sys/unix", "unsafe", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Reason:            "secrecord decodes, labels and chains; internal/secrecordhold and cmd/observer capture",
	})
}
