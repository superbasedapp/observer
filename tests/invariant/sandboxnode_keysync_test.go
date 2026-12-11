package invariant

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryAgentAccessWiringReachesSandboxNodes (SandHold phase 2 round 2,
// N3): every function that builds an Agent Access wiring with
// agentaccesswire.New also hands it the SandHold node key push
// (orgserver.WireSandboxNodeKeySync), so no path that rotates the org's
// signing keys (the server, the observer-org agent-access CLI's key rotate
// --emergency and reapply) can leave the org's nodes out: an emergency
// rotation built without it would neither push the new key nor name the
// nodes it left behind. A pooled server builds its per-organization wirings
// with agentaccesswire.NewPooledWiring and has no SandHold nodes
// (SANDHOLD-ORG-5).
func TestEveryAgentAccessWiringReachesSandboxNodes(t *testing.T) {
	root := repoRoot(t)
	// The wirings it scans live in the org server and its CLI, which the
	// public tree does not carry (scripts/release.sh PRIVATE_ONLY_PATHS).
	if _, err := os.Stat(filepath.Join(root, "internal", "orgserver", "agentaccesswire")); err != nil {
		t.Skip("internal/orgserver/agentaccesswire is private-only and absent from this tree")
	}
	var sites []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				builds, wires := false, false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch f := call.Fun.(type) {
					case *ast.SelectorExpr:
						if x, ok := f.X.(*ast.Ident); ok && x.Name == "agentaccesswire" && f.Sel.Name == "New" {
							builds = true
						}
						if f.Sel.Name == "WireSandboxNodeKeySync" {
							wires = true
						}
					case *ast.Ident:
						if f.Name == "WireSandboxNodeKeySync" {
							wires = true
						}
					}
					return true
				})
				if !builds {
					continue
				}
				rel, _ := filepath.Rel(root, path)
				site := rel + ":" + fn.Name.Name
				sites = append(sites, site)
				if !wires {
					t.Errorf("%s builds an Agent Access wiring (agentaccesswire.New) without WireSandboxNodeKeySync: its key rotations would not reach the org's SandHold nodes", site)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(sites) < 2 {
		t.Fatalf("found %d agentaccesswire.New sites (%v), want the server's and the CLI's at least: the scan is broken", len(sites), sites)
	}
}
