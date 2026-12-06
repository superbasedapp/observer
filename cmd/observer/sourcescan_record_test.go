package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sourcescan_record_test.go reads the committed source scan records under
// testdata/sourcescan. The scans themselves (every dollar site, home
// variable and keychain service the tree declares) run in tests/sourcescan,
// which fails when a record is not what the tree holds; the tests here
// compare a record with this package's own table. They read a file of this
// package instead of walking the module, so a carried gate selects
// cmd/observer by its imports and its own files, not for every change
// (tests/sourcescan's package comment).

// scanRecord returns the rows of testdata/sourcescan/<name>: one slice of
// tab separated fields per line, comment and blank lines skipped.
func scanRecord(t *testing.T, name string) [][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sourcescan", name))
	if err != nil {
		t.Fatalf("scan record %s: %v (regenerate: go test ./tests/sourcescan -run TestScanRecordsAreCurrent -update)", name, err)
	}
	var rows [][]string
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 2 {
			t.Fatalf("scan record %s: malformed line %q", name, l)
		}
		rows = append(rows, f)
	}
	if len(rows) == 0 {
		t.Fatalf("scan record %s holds no row", name)
	}
	return rows
}
