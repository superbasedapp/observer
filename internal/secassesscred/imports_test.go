package secassesscred

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_KeychainOnly pins secassesscred to the keychain seam (CLAUDE.md
// module rule 1): the credential is read and written only through internal/keystore,
// and the pure rules are internal/secassess. No database, network, subprocess or
// file watcher, and no other observer package, in particular not the security
// component (internal/secfinding, internal/secscan) or the sender
// (internal/secassessnet), which is handed a lookup function instead.
func TestPackageImports_KeychainOnly(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net", "net/http", "net/http/httptest", "crypto/tls", "os/exec",
			"syscall", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			// The pure rules: the credential kinds, what a value must meet, the slot.
			"github.com/marmutapp/superbased-observer/internal/secassess",
			// The one OS keychain seam the credential is stored through.
			"github.com/marmutapp/superbased-observer/internal/keystore",
		},
		Reason: "secassesscred stores the credential through the keychain and decides nothing else",
	})
}
