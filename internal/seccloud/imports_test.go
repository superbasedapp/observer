package seccloud

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPureImports pins the package free of process, network, database and
// file-watch imports (CLAUDE.md module boundaries).
func TestPureImports(t *testing.T) {
	banned := []string{"os/exec", "net", "net/http", "database/sql", "github.com/fsnotify/fsnotify", "internal/store", "internal/extrun"}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			for _, b := range banned {
				if p == b || strings.HasSuffix(p, "/"+b) {
					t.Errorf("%s imports %s", f, p)
				}
			}
		}
	}
}
