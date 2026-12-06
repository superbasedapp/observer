package sourcescan

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

var update = flag.Bool("update", false, "rewrite the scan records under cmd/observer/testdata/sourcescan")

// scans is the one table of records: the file name and the scan that makes
// it. A new record is a row here and a reader in cmd/observer.
var scans = []struct {
	name string
	scan func(root string) ([][]string, error)
	// min is the fewest rows a working scan finds; fewer means the scan
	// dirs or the pattern are wrong.
	min int
}{
	{BareUSDRecord, BareUSDSites, 10},
	{HomeVarsRecord, HomeVars, 10},
	{KeystoreRecord, KeystoreServices, 6},
}

// TestScanRecordsAreCurrent: each committed record equals its scan of this
// tree. cmd/observer's tests compare the records with their tables; this
// test is what makes a record say what the tree holds.
func TestScanRecordsAreCurrent(t *testing.T) {
	root := filepath.Join("..", "..")
	publictree.SkipAt(t, root, "the scan records are computed over the private tree")
	for _, s := range scans {
		rows, err := s.scan(root)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if len(rows) < s.min {
			t.Fatalf("%s: the scan found only %d row(s), want at least %d: the scan dirs or the pattern are wrong", s.name, len(rows), s.min)
		}
		want := FormatRecord(s.name, rows)
		path := filepath.Join(root, filepath.FromSlash(RecordDir), s.name)
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: a tracked testdata directory
				t.Fatal(err)
			}
			if err := os.WriteFile(path, want, 0o644); err != nil { //nolint:gosec // G306: a tracked testdata file
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path) //nolint:gosec // G304: a tracked testdata file
		if err != nil {
			t.Fatalf("%s: %v (regenerate: go test ./tests/sourcescan -run TestScanRecordsAreCurrent -update)", s.name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s/%s is stale: the tree's scan differs from the committed record.\n"+
				"Regenerate it (go test ./tests/sourcescan -run TestScanRecordsAreCurrent -update), then run cmd/observer's test that reads it "+
				"and classify what changed.\n--- committed\n%s--- scan\n%s", RecordDir, s.name, got, want)
		}
	}
}

// TestRecordRoundTrip: ParseRecord reads back what FormatRecord wrote.
func TestRecordRoundTrip(t *testing.T) {
	rows := [][]string{{"a/b.go", "marker"}, {"c.go", "nomarker"}}
	got := ParseRecord(FormatRecord("x.tsv", rows))
	if len(got) != 2 || got[0][0] != "a/b.go" || got[0][1] != "marker" || got[1][0] != "c.go" || got[1][1] != "nomarker" {
		t.Fatalf("round trip: %v", got)
	}
}

// TestBareUSDPatternMatches pins the site pattern both ways.
func TestBareUSDPatternMatches(t *testing.T) {
	for _, s := range []string{`fmt.Sprintf("$%.2f", v)`, `"cost $%.4f"`, `return "$" + strconv.FormatFloat(v)`, `"-$%+.4f"`} {
		if !BareUSDSite.MatchString(s) {
			t.Errorf("pattern misses %s", s)
		}
	}
	for _, s := range []string{`"!#$%&'*+-.^_|~"`, `"$HOME/bin"`, `"echo \"$1\""`, `"%d tok"`} {
		if BareUSDSite.MatchString(s) {
			t.Errorf("pattern over-matches %s", s)
		}
	}
}

// TestScansSkipWhatTheyShould: a comment line, a test file and an admin
// plane are no dollar site; a testdata directory holds no home variable.
func TestScansSkipWhatTheyShould(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cmd/observer/a.go", "package main\nvar _ = \"$%.2f\" // no-bare-usd:allow\n")
	write("cmd/observer/b.go", "package main\n// \"$%.2f\"\n")
	write("cmd/observer/c_test.go", "package main\nvar _ = \"$%.2f\"\n")
	write("cmd/observer/sub/d.go", "package sub\nvar _ = \"$%.2f\"\n")
	write("internal/orgserver/e.go", "package o\nvar _ = \"$%.2f\"\n")
	write("internal/x/f.go", "package x\nvar _ = \"$%.2f\"\nvar _ = \"sbo-thing-v1\"\nconst KeystoreService = \"sbo-thing-v1\"\n")
	for _, d := range HomeScanDirs {
		write(d+"/doc.go", "package p\n")
	}
	write("internal/hook/g.go", "package hook\nvar _ = \"CODEX_HOME\"\n")
	write("internal/hook/testdata/h.go", "package hook\nvar _ = \"OTHER_HOME\"\n")
	usd, err := BareUSDSites(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(usd) != 2 || usd[0][0] != "cmd/observer/a.go" || usd[0][1] != "marker" || usd[1][0] != "internal/x/f.go" || usd[1][1] != "nomarker" {
		t.Errorf("dollar sites: %v", usd)
	}
	homes, err := HomeVars(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(homes) != 1 || homes[0][0] != "CODEX_HOME" || homes[0][1] != "internal/hook/g.go" {
		t.Errorf("home vars: %v", homes)
	}
	ks, err := KeystoreServices(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 1 || ks[0][0] != "sbo-thing-v1" || ks[0][1] != "internal/x/f.go" {
		t.Errorf("keystore services: %v", ks)
	}
}
