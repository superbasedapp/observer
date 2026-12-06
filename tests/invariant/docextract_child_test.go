package invariant

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// docextract_child_test.go pins the file-extraction child (internal/
// docextractproc, v1.49 r5, ledger FILES-PROC-1) free of the network: the
// code the child runs (RunChild, docextract.Extract and the limit setters)
// links no network client of its own, on every OS a binary ships for. The
// child is the same binary as the server, so this is a pin on its code
// path; the empty environment and the closed request protocol are the rest
// of the claim (internal/docextractproc/doc.go).
//
// The only module packages the child's closure may hold are the ones below;
// a new one is a deliberate change to this list. The standard library's net
// is reached on windows through golang.org/x/sys/windows only (address
// types), and no package that dials (net/http, crypto/tls, a third-party
// client) may appear.
func TestFileExtractionChildHasNoNetwork(t *testing.T) {
	t.Parallel()
	const module = "github.com/marmutapp/superbased-observer/"
	allowed := map[string]bool{
		module + "internal/docextract":     true,
		module + "internal/docextractproc": true,
		module + "internal/jobobject":      true,
	}
	forbidden := []string{"net/http", "net/rpc", "net/smtp", "crypto/tls", "database/sql", "github.com/fsnotify/fsnotify"}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		cmd := exec.Command("go", "list", "-deps", "./internal/docextractproc")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: go list -deps: %v\n%s", goos, err, out)
		}
		for _, dep := range strings.Fields(string(out)) {
			if strings.HasPrefix(dep, module) && !allowed[dep] {
				t.Errorf("%s: the extraction child links %s; only %v may be in its closure", goos, dep, allowed)
			}
			for _, bad := range forbidden {
				if dep == bad || strings.HasPrefix(dep, bad+"/") {
					t.Errorf("%s: the extraction child links %s", goos, dep)
				}
			}
		}
	}
}
