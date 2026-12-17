package secassessreplay

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_BoxOnly pins secassessreplay to the one job its doc comment
// gives it (CLAUDE.md module rule 1): build and reach into the bubblewrap box.
// Unlike the pure packages of the module it starts a process (bwrap, and this
// binary as the box's relay) and talks HTTP over a unix socket in a folder it
// made itself, so os/exec, net and net/http are allowed here and nowhere else in
// the module. What it may not link is the node's data or the rest of the
// product: no database, no file watcher, no TLS (the box has no network and the
// relay never dials one), no logging package, and no observer package but the
// pure core (internal/secassess) and the seam types it fills in
// (internal/dashapi). In particular it never imports the service
// (internal/secassesssvc, which decides what to replay and keeps the record),
// the dashboard, the store or a credential package.
func TestPackageImports_BoxOnly(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "crypto/tls", "net/http/httptest", "net/http/httputil",
			"log", "log/slog", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			// The pure core: the request log shapes a replay answer is recorded in.
			"github.com/marmutapp/superbased-observer/internal/secassess",
			// The seam types the replay route reaches the machine through
			// (dashapi.Replay and its request, answer and failure values).
			"github.com/marmutapp/superbased-observer/internal/dashapi",
		},
		Reason: "secassessreplay builds the clean box and relays to it; the service decides and records, the dashboard owns HTTP",
	})
}
