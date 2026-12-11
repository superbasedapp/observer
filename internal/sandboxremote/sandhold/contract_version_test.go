package sandhold

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestContractManifest checks the versioned copy: MANIFEST.sha256 lists
// every file under testdata/contract/customer with its hash and nothing
// else, and VERSION names the SandHold commit the repository's
// third_party/sandhold copy was taken at.
func TestContractManifest(t *testing.T) {
	root := filepath.Dir(contractDir)
	f, err := os.Open(filepath.Join(root, "MANIFEST.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	listed := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			t.Fatalf("MANIFEST.sha256: %q is not a sha256sum line", sc.Text())
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("MANIFEST.sha256 lists %s: %v", name, err)
			continue
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != sum {
			t.Errorf("%s does not match its MANIFEST.sha256 hash (refresh the manifest only with the copy)", name)
		}
		listed[name] = true
	}
	files, _ := filepath.Glob(filepath.Join(contractDir, "*.json"))
	for _, p := range files {
		if n := "customer/" + filepath.Base(p); !listed[n] {
			t.Errorf("%s is not in MANIFEST.sha256", n)
		}
	}
	if len(files) != len(listed) {
		t.Errorf("MANIFEST.sha256 lists %d files, the copy has %d", len(listed), len(files))
	}

	v, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^sandhold-contract ([0-9a-f]{40}) \d{4}-\d{2}-\d{2}\n$`).FindStringSubmatch(string(v))
	if m == nil {
		t.Fatalf("VERSION %q is not \"sandhold-contract <commit> <date>\"", v)
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "..", "third_party", "sandhold", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), m[1]) {
		t.Errorf("VERSION names SandHold %s, but third_party/sandhold/README.md does not: the two copies are from different commits", m[1])
	}
}
