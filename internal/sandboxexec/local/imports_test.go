package local

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportsStayOutOfTheNodeComponents pins the executor free of SQL, HTTP
// and fsnotify, of the node components whose facts the cmd layer injects
// (the isolation engine, the sandbox planner, the backend registry), of the
// impure runner host (the cmd layer builds the base runner) and of the MCP
// gateway (it reaches tools only through sandboxexec.Tools).
func TestImportsStayOutOfTheNodeComponents(t *testing.T) {
	forbidden := []string{
		"database/sql", "net/http", "github.com/fsnotify/fsnotify",
		"github.com/marmutapp/superbased-observer/internal/isolation",
		"github.com/marmutapp/superbased-observer/internal/sandbox",
		"github.com/marmutapp/superbased-observer/internal/sandboxbackend",
		"github.com/marmutapp/superbased-observer/internal/extrun/host",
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
					t.Errorf("%s imports %s", f, p)
				}
			}
		}
	}
}
