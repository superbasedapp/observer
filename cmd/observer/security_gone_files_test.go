//go:build !sbo_omit_security

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestGoneFilesState: in a repository with a linked worktree inside the
// project, a file the main checkout no longer holds is removed only when the
// worktree does not hold it either (a worktree run records its findings on
// the main project at the same relative path); a file under the left-out
// worktree folder is "other checkout"; an existing file and an out-of-tree
// worktree's sighting are left as they are.
func TestGoneFilesState(t *testing.T) {
	root := evalDir(t, t.TempDir())
	gitRun(t, root, "init", "-q")
	gitRun(t, root, "config", "user.email", "t@example.com")
	gitRun(t, root, "config", "user.name", "t")
	for _, name := range []string{"shared.py", "only_main.py", "kept.py"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitRun(t, root, "add", ".")
	gitRun(t, root, "commit", "-q", "-m", "first")
	gitRun(t, root, "worktree", "add", "-q", filepath.Join(root, ".claude", "worktrees", "feat"))
	// The main checkout drops two files; the worktree keeps its copies of
	// both, then drops only_main.py.
	for _, name := range []string{"shared.py", "only_main.py"} {
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, ".claude", "worktrees", "feat", "only_main.py")); err != nil {
		t.Fatal(err)
	}
	env := newGoneFilesEnv(root, []string{".claude/worktrees/feat"})
	for _, c := range []struct {
		path string
		want fileGoneState
	}{
		{"only_main.py", fileRemoved},
		{"shared.py", fileInProject},
		{"kept.py", fileInProject},
		{".claude/worktrees/feat/kept.py", fileOtherCheckout},
		{store.WorktreeSightingPath(filepath.Join(t.TempDir(), "wt"), "gone.py"), fileInProject},
	} {
		if got := env.state(c.path); got != c.want {
			t.Errorf("state(%q) = %d, want %d", c.path, got, c.want)
		}
	}
}

// evalDir makes directory p and returns its path with symlinks resolved (a
// temp dir under a symlinked /tmp, or macOS's /var, compares equal to the
// path git and the scanners report). Here, not in the Linux-only live
// tests that also use it, so this file builds on every platform.
func evalDir(t *testing.T, p string) string {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
