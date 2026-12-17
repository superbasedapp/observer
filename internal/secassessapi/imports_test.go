package secassessapi

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports_Pure pins secassessapi to the work its doc comment claims
// (CLAUDE.md module rule 1): it reads bytes it is given and decides. It opens no
// file, makes no connection and starts no process, so it imports no database,
// network client, filesystem or process package (net/url and net/netip only
// parse a base address and an OpenAPI server list, they dial nothing), and no
// observer package but the pure core internal/secassess. The sender that dials
// is internal/secassessapinet and the credential store is
// internal/secassessaccounts; both are handed in by the cmd layer, never
// imported here. The only third-party import is the YAML reader for the OpenAPI
// file.
func TestPackageImports_Pure(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net", "net/http", "net/http/httptest", "crypto/tls", "os", "os/exec",
			"io/ioutil", "io/fs", "syscall", "log", "log/slog", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Except: []string{
			// The pure core: the request log, the evidence rows and the report shape
			// this package's PentestDoc is read through.
			"github.com/marmutapp/superbased-observer/internal/secassess",
		},
		StdlibOnly: true,
		Allowed: []string{
			"github.com/marmutapp/superbased-observer/internal/secassess",
			// The OpenAPI 3.0 and 3.1 file reader.
			"gopkg.in/yaml.v3",
		},
		Reason: "secassessapi reads bytes it is given and decides; secassessapinet dials and secassessaccounts holds the credentials",
	})
}
