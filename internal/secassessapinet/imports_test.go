package secassessapinet

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_SenderOnly pins the sender to its two pure packages: no
// database, no process, no logging, no other observer package. It is the only
// package of the API access test that dials, and it decides nothing else.
func TestPackageImports_SenderOnly(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "os/exec", "net/http/httputil", "github.com/fsnotify/fsnotify",
			"log", "log/slog", "log/syslog",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			"github.com/marmutapp/superbased-observer/internal/secassess",
			"github.com/marmutapp/superbased-observer/internal/secassessapi",
			// The pin's own helper.
			"github.com/marmutapp/superbased-observer/internal/testsupport/importpin",
		},
		Reason: "secassessapinet sends the API access test's requests to this machine and decides nothing else",
	})
}
