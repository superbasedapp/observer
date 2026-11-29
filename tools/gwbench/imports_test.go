package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/marmutapp/superbased-observer"

// isPrivate reports whether an import path is under this module's internal/
// tree (any depth), the tree release.sh keeps out of the public repository.
func isPrivate(path string) bool {
	return strings.HasPrefix(path, module+"/") && strings.Contains(path+"/", "/internal/")
}

// TestGwbenchImportsNoInternalPackage pins the harness as a black box
// (benchmark plan section 5, review F-10): no package under tools/gwbench,
// test files included, imports anything under this module's internal/ tree,
// directly or through any dependency. Two checks: every .go file's own import
// list (needs nothing), and the whole package graph from `go list -deps
// -test` (skipped only when the go tool is not on PATH).
func TestGwbenchImportsNoInternalPackage(t *testing.T) {
	fset := token.NewFileSet()
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		files++
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if isPrivate(p) {
				t.Errorf("%s imports %s", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 10 {
		t.Fatalf("walked only %d files", files)
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH; the per-file check above still ran")
	}
	out, err := exec.Command(goTool, "list", "-deps", "-test", "-f", "{{.ImportPath}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	n := 0
	for _, p := range strings.Fields(string(out)) {
		n++
		if isPrivate(p) {
			t.Errorf("the package graph of tools/gwbench reaches %s", p)
		}
	}
	if n < 20 {
		t.Fatalf("go list returned only %d packages", n)
	}
}

func TestIsPrivate(t *testing.T) {
	for p, want := range map[string]bool{
		module + "/internal/aigateway":        true,
		module + "/internal/aigateway/gwload": true,
		module + "/tools/gwbench/stats":       false,
		module + "/cmd/observer":              false,
		"internal/abi":                        false,
		"golang.org/x/net/internal/socks":     false,
		module + "/tools/x/internal/y":        true,
	} {
		if got := isPrivate(p); got != want {
			t.Errorf("isPrivate(%q) = %v", p, got)
		}
	}
}
