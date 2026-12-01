package invariant

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sdkJavaDependency matches a Maven dependency on the Java SDK and captures
// its version.
var sdkJavaDependency = regexp.MustCompile(`(?s)<groupId>app\.superbased</groupId>\s*<artifactId>superbased-sdk</artifactId>\s*<version>([^<]+)</version>`)

// sdkJavaProjectVersion matches the Java SDK's own project version (the first
// <version> after its artifactId).
var sdkJavaProjectVersion = regexp.MustCompile(`(?s)<artifactId>superbased-sdk</artifactId>\s*<version>([^<]+)</version>`)

// TestJavaExamplesPinTheCurrentSDK pins every example's Java SDK dependency
// to the version sdk/java builds (e2e v1.47.0 finding I-6: the sdk-direct
// Java example still pinned 0.2.0 after the SDK went to 0.3.0, so its
// build could not resolve the artifact the playbook installs from this
// checkout). The Python and TypeScript examples install from the checkout by
// path, so they carry no version to drift.
func TestJavaExamplesPinTheCurrentSDK(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "sdk", "java", "pom.xml"))
	if err != nil {
		t.Fatalf("read sdk/java/pom.xml: %v", err)
	}
	m := sdkJavaProjectVersion.FindSubmatch(raw)
	if m == nil {
		t.Fatal("sdk/java/pom.xml: no superbased-sdk project version")
	}
	want := strings.TrimSpace(string(m[1]))
	seen := 0
	err = filepath.WalkDir(filepath.Join(root, "examples"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "target") {
			return filepath.SkipDir
		}
		if d.IsDir() || d.Name() != "pom.xml" {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, dep := range sdkJavaDependency.FindAllSubmatch(body, -1) {
			seen++
			if got := strings.TrimSpace(string(dep[1])); got != want {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s pins superbased-sdk %s, want %s (sdk/java/pom.xml)", filepath.ToSlash(rel), got, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk examples: %v", err)
	}
	if seen == 0 {
		t.Fatal("no example depends on the Java SDK: the pattern no longer matches the poms")
	}
}
