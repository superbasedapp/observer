package seccloudapi

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoIOImports pins the package pure: no network, no exec, no database,
// no file system, no store. The network is injected (Fetcher).
func TestNoIOImports(t *testing.T) {
	banned := []string{
		"net", "net/http", "os", "os/exec", "database/sql", "github.com/fsnotify/fsnotify", "io/fs",
		"github.com/marmutapp/superbased-observer/internal/store", "github.com/marmutapp/superbased-observer/internal/extrun",
	}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, b := range banned {
				if p == b {
					t.Errorf("%s imports %s", f, p)
				}
			}
		}
	}
}
