package secassessfixture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// mockFile is the one non-test file allowed to import net/http: the scripted
// mock model, which serves requests handed to its Handler.
const mockFile = "mockmodel.go"

// TestPackageImports_Pure pins the non-test code of secassessfixture to
// string, JSON and table work (CLAUDE.md module rule 1): no database,
// network, subprocess, filesystem or other observer package. The tests of the
// package read files and, only with OBSERVER_SECASSESS_FIXTURE=1, start the
// application; the pin scans the non-test files only. net/http is allowed in
// mockmodel.go alone (the mock's Handler); every other file stays free of it.
func TestPackageImports_Pure(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql", "net", "net/http/httptest", "crypto/tls", "os", "os/exec",
			"io/ioutil", "io/fs", "syscall", "github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Custom: func(file, importPath string) string {
			if importPath == "net/http" && filepath.Base(file) != mockFile {
				return "net/http is allowed in " + mockFile + " only"
			}
			return ""
		},
		Reason: "secassessfixture decodes the answer key; the tests read and run",
	})
}

// TestMockModelImports pins the scripted mock model to what it needs: the
// standard library without the network, process, file or logging packages. It
// serves requests handed to its Handler (net/http) and dials nothing.
func TestMockModelImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Files: []string{mockFile},
		Forbidden: []string{
			"net", "net/http/httptest", "net/http/httputil", "net/http/httptrace", "crypto/tls",
			"os", "os/exec", "io/ioutil", "io/fs", "syscall", "database/sql",
			"log", "log/slog", "github.com/fsnotify/fsnotify",
		},
		StdlibOnly: true,
		Reason:     "the mock model answers requests; it opens no connection, reads no file and runs no process",
	})
}

// TestMockModelDoesNotDial pins that mockmodel.go uses net/http only for the
// server side: it names no client, no default transport, no request
// constructor and no listener.
func TestMockModelDoesNotDial(t *testing.T) {
	banned := map[string]bool{
		"Get": true, "Head": true, "Post": true, "PostForm": true, "Client": true,
		"DefaultClient": true, "DefaultTransport": true, "Transport": true,
		"NewRequest": true, "NewRequestWithContext": true,
		"ListenAndServe": true, "ListenAndServeTLS": true, "Serve": true, "Server": true,
		"ProxyFromEnvironment": true,
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, mockFile, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	used := 0
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" {
			used++
			if banned[sel.Sel.Name] {
				t.Errorf("%s: uses http.%s: the mock only answers requests", fset.Position(sel.Pos()), sel.Sel.Name)
			}
		}
		return true
	})
	if used == 0 {
		t.Fatal("found no use of net/http in the mock: the pin would be vacuous")
	}
}
