package sandboxexec

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportsArePure pins the core free of SQL, HTTP, fsnotify and the node
// components it must not reach (the cmd layer injects their facts).
func TestImportsArePure(t *testing.T) {
	forbidden := []string{
		"database/sql", "net/http", "github.com/fsnotify/fsnotify",
		"github.com/marmutapp/superbased-observer/internal/sandboxbackend",
		"github.com/marmutapp/superbased-observer/internal/isolation",
		"github.com/marmutapp/superbased-observer/internal/execledger",
		"github.com/marmutapp/superbased-observer/internal/mcpgw",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbidden {
				if p == bad || strings.HasPrefix(p, bad+"/") {
					t.Errorf("%s imports %s (sandboxexec core must stay pure)", f, p)
				}
			}
		}
	}
}
