//go:build !sbo_omit_cloud_intelligence

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// cloudServerAPIDir is the package whose mux registrations the Observer Cloud
// console calls.
const cloudServerAPIDir = "../../internal/cloudserver/api"

// cloudConsoleRoutes parses internal/cloudserver/api's non-test sources and
// returns every pattern passed to mux.Handle / mux.HandleFunc that the
// console (browser) reaches: /portal..., /connect... and the root. It
// resolves "METHOD " + aConstant the way that package's own retired_test.go
// does; an unresolvable portal registration fails the test.
func cloudConsoleRoutes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(cloudServerAPIDir)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(cloudServerAPIDir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	consts := map[string]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if v, err := strconv.Unquote(lit.Value); err == nil {
								consts[n.Name] = v
							}
						}
					}
				}
			}
		}
	}
	var resolve func(e ast.Expr) (string, bool)
	resolve = func(e ast.Expr) (string, bool) {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(v.Value)
			return s, err == nil
		case *ast.Ident:
			s, ok := consts[v.Name]
			return s, ok
		case *ast.BinaryExpr:
			if v.Op != token.ADD {
				return "", false
			}
			l, lok := resolve(v.X)
			r, rok := resolve(v.Y)
			return l + r, lok && rok
		}
		return "", false
	}
	var out []string
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "mux" {
				return true
			}
			p, ok := resolve(call.Args[0])
			if !ok {
				// Only a console route matters here; staff/OIDC patterns
				// built from other packages' constants are not console routes.
				if lit, isLit := call.Args[0].(*ast.BinaryExpr); isLit {
					if l, lok := resolve(lit.X); lok && strings.Contains(l, "/portal") {
						t.Errorf("%s: a console registration this test cannot resolve", fset.Position(call.Pos()))
					}
				}
				return true
			}
			if cloudConsoleRoute(p) {
				out = append(out, p)
			}
			return true
		})
	}
	return out
}

// cloudConsoleRoute reports whether a pattern is one the console's browser
// reaches.
func cloudConsoleRoute(p string) bool {
	path := p
	if _, rest, ok := strings.Cut(p, " "); ok {
		path = rest
	}
	return strings.HasPrefix(path, "/portal") || strings.HasPrefix(path, "/connect") || path == "/{$}"
}

// TestCloudPortalWebCLIParity: every console route has an `observer` verb, a
// reasoned exemption, or a TODO row, and the TODO list never grows.
func TestCloudPortalWebCLIParity(t *testing.T) {
	routes := cloudConsoleRoutes(t)
	if len(routes) < 50 {
		t.Fatalf("only %d console routes found; the walk would be vacuous", len(routes))
	}
	root := newRootCmd()
	seen := map[string]bool{}
	todo := 0
	for _, r := range routes {
		if seen[r] {
			continue
		}
		seen[r] = true
		p, ok := cloudPortalWebParity[r]
		if !ok {
			t.Errorf("console route %q has no CLI verb: add one, or a reasoned exemption, in webparity.go", r)
			continue
		}
		set := 0
		for _, v := range []string{p.Verb, p.Exempt, p.TODO} {
			if strings.TrimSpace(v) != "" {
				set++
			}
		}
		if set != 1 {
			t.Errorf("row %q must set exactly one of Verb, Exempt, TODO", r)
		}
		if p.Verb != "" && !findVerb(root, p.Verb) {
			t.Errorf("row %q names `observer %s`, which is not in the command tree", r, p.Verb)
		}
		if p.TODO != "" {
			todo++
		}
	}
	for r := range cloudPortalWebParity {
		if !seen[r] {
			t.Errorf("row %q names a route the cloud server does not register (stale row)", r)
		}
	}
	if todo != cloudPortalTODOMax {
		t.Errorf("%d TODO rows, cloudPortalTODOMax is %d: lower the ratchet when a verb lands, never raise it", todo, cloudPortalTODOMax)
	}
}
