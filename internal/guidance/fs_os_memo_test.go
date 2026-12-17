package guidance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes files (path relative to root -> body) under root.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestOSFSResolvesUnderAListedDirectory pins what dirMemo saves: a "**"
// walk resolves a path through its listed parent with one lstat, so a
// whole scan resolves only the root (and nothing else) through
// filepath.EvalSymlinks. Before, every listing and every candidate file
// was resolved from the volume root. Not parallel: it swaps the package's
// resolution calls for counting ones.
func TestOSFSResolvesUnderAListedDirectory(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"CLAUDE.md":            "# root\n",
		"a/CLAUDE.md":          "# a\n",
		"a/b/c/CLAUDE.md":      "# c\n",
		"d/e/notes.txt":        "x\n",
		"f/g/h/AGENTS.md":      "# h\n",
		"f/g/h/i/deep/x.md":    "x\n",
		"web/src/comp/app.tsx": "x\n",
	})
	evals := 0
	eval := osEvalSymlinks
	t.Cleanup(func() { osEvalSymlinks = eval })
	osEvalSymlinks = func(p string) (string, error) {
		evals++
		return eval(p)
	}
	res, err := Scan(context.Background(), root, OSFSProject(root), Options{Tools: []string{"claude-code"}, MaxFileBytes: 1 << 20, MaxDepth: 4})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var got []string
	for _, f := range res.Files {
		got = append(got, f.RelPath)
	}
	for _, want := range []string{"CLAUDE.md", "a/CLAUDE.md", "a/b/c/CLAUDE.md"} {
		found := false
		for _, g := range got {
			found = found || g == want
		}
		if !found {
			t.Errorf("scan missed %s; got %v", want, got)
		}
	}
	t.Logf("full path resolutions: %d", evals)
	if evals > 2 {
		t.Errorf("%d full path resolutions in one scan, want at most 2 (the root)", evals)
	}
}

// TestOSFSRefusesAFileSwappedForAnEscapingLink pins that dirMemo never
// keeps a file: within ONE FS value, a guidance file replaced by a link
// leaving the anchors after it was read is refused on the next read, and a
// directory replaced the same way is refused by the next FS value (a value
// is for one scan).
func TestOSFSRefusesAFileSwappedForAnEscapingLink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if insideHome(t, outside) {
		t.Skip("the temp dir lives under the operator's home, which is itself an anchor")
	}
	writeTree(t, root, map[string]string{"sub/CLAUDE.md": "# inside\n"})
	writeTree(t, outside, map[string]string{"secret.md": "SECRET\n", "CLAUDE.md": "# outside\n"})
	fsys := OSFSProject(root)
	sub := filepath.ToSlash(filepath.Join(root, "sub"))
	file := sub + "/CLAUDE.md"
	if _, err := fsys.ReadDir(sub); err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if _, err := fsys.ReadFile(file); err != nil {
		t.Fatalf("first read: %v", err)
	}
	if err := os.Remove(filepath.FromSlash(file)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.md"), filepath.FromSlash(file)); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if b, err := fsys.ReadFile(file); !errors.Is(err, ErrOutsideAnchors) {
		t.Fatalf("second read through the same FS: %q, %v; want ErrOutsideAnchors", b, err)
	}

	// The directory itself becomes a link out of the project: the next
	// scan (a new FS value, as every caller builds one per pass) refuses it.
	if err := os.RemoveAll(filepath.FromSlash(sub)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.FromSlash(sub)); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(context.Background(), root, OSFSProject(root), Options{Tools: []string{"claude-code"}, MaxFileBytes: 1 << 20, MaxDepth: 4})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, f := range res.Files {
		if strings.HasPrefix(f.RelPath, "sub/") {
			t.Errorf("a file under the escaping directory link was scanned: %+v", f)
		}
	}
}
