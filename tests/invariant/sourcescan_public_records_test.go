package invariant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSourceScanRecordsNameOnlyPublicFiles: the source scan records under
// cmd/observer/testdata/sourcescan name no file the public tree strips
// (scripts/release.sh PRIVATE_ONLY_PATHS and PRIVATE_ONLY_FILES).
//
// tests/sourcescan computes the records over the private tree and skips on
// the public tree, while cmd/observer's tests read them on both. A record
// that names only public files is also the public tree's own scan: no
// stripped file contributes a row, and none can displace a public file as
// a row's first or last declaring file (the home-vars and keystore
// records name one file per row). So public CI reads a record that is true
// of the tree it tests, without re-running the scan there (v1.49.0 round-3
// gate-speed review). A failure here means a private-only file now holds a
// dollar site, a home variable or a keychain service: move the site, or
// make the reading test on cmd/observer tolerate the public tree.
func TestSourceScanRecordsNameOnlyPublicFiles(t *testing.T) {
	root, src := releaseScript(t)
	var stripped []string
	for _, arr := range []string{"PRIVATE_ONLY_PATHS", "PRIVATE_ONLY_FILES"} {
		for _, p := range bashArray(t, src, arr) {
			if i := strings.Index(p, "#"); i >= 0 {
				p = p[:i]
			}
			if p = strings.Trim(strings.TrimSpace(p), "/"); p != "" {
				stripped = append(stripped, p)
			}
		}
	}
	if len(stripped) < 20 {
		t.Fatalf("read only %d stripped paths from release.sh: the array parse is wrong", len(stripped))
	}
	dir := filepath.Join(root, "cmd", "observer", "testdata", "sourcescan")
	recs, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil || len(recs) < 3 {
		t.Fatalf("source scan records under %s: %v (%d found)", dir, err, len(recs))
	}
	for _, rec := range recs {
		b, err := os.ReadFile(rec) //nolint:gosec // G304: a tracked testdata file
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, field := range strings.Split(line, "\t") {
				for _, p := range stripped {
					if field == p || strings.HasPrefix(field, p+"/") {
						t.Errorf("%s: row %q names %s, which the public tree strips (release.sh lists %s)",
							filepath.Base(rec), line, field, p)
					}
				}
			}
		}
	}
}
