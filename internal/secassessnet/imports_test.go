package secassessnet

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

const modulePrefix = "github.com/marmutapp/superbased-observer/"

// TestSecassessnetImports pins the egress package's import boundary (lane
// W3-SECASSESS-LLMRT, requirement R5): it is the only package of the security
// assessments module that dials, so it may name no other internal package than
// internal/secassess (for the shared record types and the failure words), runs
// no process, opens no database, reverse-proxies nothing and logs nothing. The
// always-on daemon packages, the dashboard, the org server, the AI gateway and
// the Plane A packages are named one by one so a failure says which boundary it
// broke.
func TestSecassessnetImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"os/exec", "database/sql", "net/http/httputil",
			// Logging: nothing in this package logs.
			"log", "log/slog", "log/syslog",
			"github.com/sirupsen/logrus", "go.uber.org/zap", "github.com/rs/zerolog",
			"github.com/charmbracelet/log", "github.com/go-kit/log",
		},
		ForbiddenTrees: []string{
			modulePrefix + "internal/proxy",
			modulePrefix + "internal/store",
			modulePrefix + "internal/watcher",
			modulePrefix + "internal/hook",
			modulePrefix + "internal/aigateway",
			modulePrefix + "internal/obs",
			modulePrefix + "internal/orgserver",
			modulePrefix + "internal/applane",
			modulePrefix + "internal/edge",
			modulePrefix + "internal/mcpgw",
		},
		// Every other internal package, whatever it is.
		ForbiddenPrefixes: []string{modulePrefix},
		Except:            []string{modulePrefix + "internal/secassess"},
		Reason:            "secassessnet is the module's one egress package: it imports only internal/secassess",
	})
}

// TestSecassessnetPrintsAndLogsNothing pins "no logging of any kind": no file of
// the package (tests excepted) calls fmt.Print*, fmt.Fprint* to a standard
// stream, println or print, or touches os.Stdout or os.Stderr. fmt.Errorf and
// fmt.Sprintf build text and are fine.
func TestSecassessnetPrintsAndLogsNothing(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	scanned := 0
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		scanned++
		fmtName := ""
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "fmt" {
				fmtName = "fmt"
				if imp.Name != nil {
					fmtName = imp.Name.Name
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "println" || id.Name == "print") {
					t.Errorf("%s: calls the builtin %s", fset.Position(x.Pos()), id.Name)
				}
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && fmtName != "" && id.Name == fmtName &&
						(strings.HasPrefix(sel.Sel.Name, "Print") || strings.HasPrefix(sel.Sel.Name, "Fprint")) {
						t.Errorf("%s: calls fmt.%s", fset.Position(x.Pos()), sel.Sel.Name)
					}
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "os" && (x.Sel.Name == "Stdout" || x.Sel.Name == "Stderr") {
					t.Errorf("%s: touches os.%s", fset.Position(x.Pos()), x.Sel.Name)
				}
			}
			return true
		})
	}
	if scanned < 3 {
		t.Fatalf("scanned %d files, want at least 3: the pin would be vacuous", scanned)
	}
}

// TestSecassessnetHasNoInsecureTLSOrEnvironmentProxy pins the two settings no
// code of the package may carry: InsecureSkipVerify and the environment's proxy
// function.
func TestSecassessnetHasNoInsecureTLSOrEnvironmentProxy(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				// A composite literal field set to true is the danger; false (an
				// explicit off) is the only value this package may write.
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
					if v, ok := x.Value.(*ast.Ident); !ok || v.Name != "false" {
						t.Errorf("%s: sets InsecureSkipVerify", fset.Position(x.Pos()))
					}
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "ProxyFromEnvironment" || x.Sel.Name == "DefaultTransport" || x.Sel.Name == "DefaultClient" {
					t.Errorf("%s: uses http.%s: the sender builds its own transport and client", fset.Position(x.Pos()), x.Sel.Name)
				}
			}
			return true
		})
	}
}
