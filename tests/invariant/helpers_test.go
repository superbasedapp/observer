package invariant

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Helpers shared across the invariant suites. They live here rather than in
// a topical test file, so removing one suite never breaks the others.

// repoRoot walks up from the test's working directory until it finds the
// go.mod, so the guard works regardless of where `go test` is invoked.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("repoRoot: go.mod not found above %s", dir)
		}
		dir = parent
	}
}

// uniqueSorted returns the distinct strings of xs in sorted order.
func uniqueSorted(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// releaseScript reads scripts/release.sh, skipping when the tree does not
// carry it (it is private-only). It and the two bash readers below live here,
// not in the private-only release_public_patch_test.go, because public test
// files call them too (sourcescan_public_records_test.go: the v1.49.0
// preflight found the public tree's vet gate failing on the orphaned call).
func releaseScript(t *testing.T) (root, src string) {
	t.Helper()
	root = repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "release.sh"))
	if err != nil {
		t.Skip("scripts/release.sh is private-only and absent from this tree")
	}
	return root, string(raw)
}

// bashArray returns the entries of a `readonly NAME=(` block, comments and
// blank lines dropped.
func bashArray(t *testing.T, src, name string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?ms)^readonly ` + regexp.QuoteMeta(name) + `=\(\n(.*?)^\)`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("release.sh has no readonly %s=( ... ) array", name)
	}
	var out []string
	for _, line := range strings.Split(m[1], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// bashVar returns the single-quoted value of a top-level `readonly NAME='...'`.
func bashVar(t *testing.T, src, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^readonly ` + regexp.QuoteMeta(name) + `='([^']*)'$`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("release.sh has no readonly %s='...'", name)
	}
	return m[1]
}

// bashFunction returns a top-level `name() { ... }` definition.
func bashFunction(t *testing.T, src, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?ms)^` + regexp.QuoteMeta(name) + `\(\) \{\n.*?^\}\n`)
	fn := re.FindString(src)
	if fn == "" {
		t.Fatalf("release.sh has no top-level %s() function", name)
	}
	return fn
}
