package secassesssvc

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestPackageImports pins the service to the standard library and the pure
// core: no HTTP, no database, no dashboard or store, no security component
// package and no keystore or cloud credential package (the module never reads
// or stores a cloud credential), no subprocess. Its atomic file writer is its
// own (atomicfile.go): internal/fsatomic links golang.org/x/sys/windows, and so
// net, on Windows.
func TestPackageImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"database/sql", "net", "net/http", "os/exec", "github.com/fsnotify/fsnotify"},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/",
		},
		Except: []string{
			"github.com/marmutapp/superbased-observer/internal/secassess",
			// The module's own pure tables of standards (the OWASP LLM editions
			// a run is stamped with).
			"github.com/marmutapp/superbased-observer/internal/secassess/standards",
			// The pure core of the API access tests (lane A5): the OpenAPI reader,
			// the check rules and the result document. It links no net or net/http
			// (its own imports_test pins that), so it may sit in this package.
			"github.com/marmutapp/superbased-observer/internal/secassessapi",
		},
		Reason: "secassesssvc is the module's I/O over plain values; the dashboard owns HTTP and the seams",
	})
}
