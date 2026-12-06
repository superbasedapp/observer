package docextractproc

import (
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestChildHasNoNetwork pins the child's code path free of the network: no
// file of the package imports net or net/http (the child runs RunChild and
// docextract.Extract only; docextract's own imports_test forbids net, os
// and os/exec in the extractor).
func TestChildHasNoNetwork(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net" || strings.HasPrefix(p, "net/") || p == "database/sql" || strings.Contains(p, "fsnotify") {
				t.Errorf("%s imports %s", e.Name(), p)
			}
		}
	}
}
