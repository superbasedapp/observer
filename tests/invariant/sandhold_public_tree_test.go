package invariant

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestSandHoldPrivateContractsStayOffThePublicTree pins that every
// entry (directory or file) of SandHold's contract copy except
// contract/customer is on
// release.sh's PRIVATE_ONLY_PATHS: those contracts (node and fleet admin,
// licence, telemetry, billing upstream) are SandHold's private API and must
// never reach the public repository. contract/customer and the README stay
// public because the SandHold client's public tests read them, and no
// public Go file may name an excluded directory, nor a billing API route
// ("/billing/v1/"): that API is private too (operator ruling 2026-12-07).
func TestSandHoldPrivateContractsStayOffThePublicTree(t *testing.T) {
	root, src := releaseScript(t)
	listed := bashArray(t, src, "PRIVATE_ONLY_PATHS")
	under := func(f string) (string, bool) {
		for _, p := range listed {
			p = strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
			if p == f || strings.HasPrefix(f, p+"/") {
				return p, true
			}
		}
		return "", false
	}
	privateFile := map[string]bool{}
	for _, f := range bashArray(t, src, "PRIVATE_ONLY_FILES") {
		privateFile[f] = true
	}
	sweep := regexp.MustCompile(`(?m)` + bashVar(t, src, "PRIVATE_PACKAGE_IMPORT_RE"))
	contract := filepath.Join(root, "third_party", "sandhold", "contract")
	entries, err := os.ReadDir(contract)
	if err != nil {
		t.Fatalf("read %s: %v", contract, err)
	}
	// Every entry, file or directory: the contract README describes the
	// private APIs too, so it is private like them.
	var private []string
	for _, e := range entries {
		f := "third_party/sandhold/contract/" + e.Name()
		p, ok := under(f)
		switch {
		case e.Name() == "customer" && ok:
			t.Errorf("PRIVATE_ONLY_PATHS entry %s drops %s, which the public client tests read", p, f)
		case e.Name() != "customer" && !ok:
			t.Errorf("%s is SandHold's private contract but PRIVATE_ONLY_PATHS does not list it: the next release would publish it", f)
		}
		if e.Name() != "customer" {
			private = append(private, e.Name())
		}
	}
	for _, f := range []string{"third_party/sandhold/README.md", "third_party/sandhold/LICENSE", "third_party/sandhold/NOTICE"} {
		if p, ok := under(f); ok {
			t.Errorf("PRIVATE_ONLY_PATHS entry %s drops %s, which stays public", p, f)
		}
	}
	// No public Go file names an excluded directory, so the public tree's
	// tests never read one.
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if _, ok := under(rel); ok || d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || rel == "tests/invariant/sandhold_public_tree_test.go" || privateFile[rel] {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		s := string(b)
		if sweep.MatchString(s) {
			return nil // release.sh drops a file that imports a private package
		}
		if strings.Contains(s, "/billing/v1/") {
			t.Errorf("%s names a SandHold billing API route; that API stays off the public tree", rel)
		}
		if !strings.Contains(s, "sandhold") && !strings.Contains(s, "SandHold") {
			return nil
		}
		for _, n := range private {
			if strings.Contains(s, "contract/"+n) || strings.Contains(s, `"contract", "`+n+`"`) {
				t.Errorf("%s names SandHold's private contract entry %s, which the public tree does not carry", rel, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
