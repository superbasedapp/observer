package secassessclose

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_PureKeys pins secassessclose to the three pure packages it
// computes a key from: no database, network, subprocess or file watcher, and no
// other observer package. The one file it reads is the flagged file of an
// import, through os.Root (context.go).
func TestPackageImports_PureKeys(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net", "net/http", "net/http/httptest", "crypto/tls", "os/exec",
			"syscall", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			"github.com/marmutapp/superbased-observer/internal/secassess",
			"github.com/marmutapp/superbased-observer/internal/secfinding",
			"github.com/marmutapp/superbased-observer/internal/secscan",
		},
		Reason: "secassessclose computes the import's local key from the import's own pure inputs",
	})
}
