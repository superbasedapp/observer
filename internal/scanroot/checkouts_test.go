package scanroot

import (
	"testing"
	"testing/fstest"
)

// TestClassify: a linked worktree is left out, a submodule (and a
// submodule's path that merely holds "worktrees") stays in.
func TestClassify(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		g    GitFile
		want Kind
	}{
		{"no pointer", GitFile{}, KindNone},
		{"linked worktree, admin folder read", GitFile{Pointer: "/r/.git/worktrees/feat", Commondir: true}, KindLinkedWorktree},
		{"linked worktree, layout only", GitFile{Pointer: "/r/.git/worktrees/feat"}, KindLinkedWorktree},
		{"relative windows pointer", GitFile{Pointer: `..\..\..\.git\worktrees\feat`}, KindLinkedWorktree},
		{"submodule", GitFile{Pointer: "../.git/modules/lib"}, KindSubmodule},
		{"submodule at a worktrees path", GitFile{Pointer: "../../.git/modules/worktrees/x"}, KindSubmodule},
		{"a submodule's own linked worktree", GitFile{Pointer: "/r/.git/modules/lib/worktrees/w", Commondir: true}, KindLinkedWorktree},
		{"separate git dir", GitFile{Pointer: "/srv/repos/app.git"}, KindSeparateGitDir},
	} {
		if got := Classify(c.g); got != c.want {
			t.Errorf("%s: Classify = %q, want %q", c.name, got, c.want)
		}
	}
	if ParseGitFile("gitdir: /r/.git/worktrees/a\n") != "/r/.git/worktrees/a" || ParseGitFile("ref: x") != "" {
		t.Fatal("ParseGitFile")
	}
}

// TestOtherCheckouts: the walk finds the linked worktree, not the
// submodule, and nothing below a folder it leaves out.
func TestOtherCheckouts(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"package-lock.json":                        {},
		".claude/worktrees/feat/.git":              {Data: []byte("gitdir: /p/.git/worktrees/feat\n")},
		".claude/worktrees/feat/package-lock.json": {},
		".claude/worktrees/feat/inner/.git":        {Data: []byte("gitdir: /p/.git/worktrees/inner\n")},
		"vendor/lib/.git":                          {Data: []byte("gitdir: ../../.git/modules/vendor/lib\n")},
		"vendor/lib/package-lock.json":             {},
		"node_modules/x/.git":                      {Data: []byte("gitdir: /p/.git/worktrees/x\n")},
	}
	read := func(rel string) (GitFile, bool) {
		b, err := fsys.ReadFile(rel + "/.git")
		if err != nil {
			return GitFile{}, false
		}
		return GitFile{Pointer: ParseGitFile(string(b))}, true
	}
	dirs, complete := OtherCheckouts(fsys, read, 0)
	if !complete || len(dirs) != 1 || dirs[0] != ".claude/worktrees/feat" {
		t.Fatalf("OtherCheckouts = %v %v", dirs, complete)
	}
	if d, ok := InOtherCheckout(".claude/worktrees/feat/package-lock.json", dirs); !ok || d != dirs[0] {
		t.Fatal("a file in the worktree")
	}
	if _, ok := InOtherCheckout(".claude/worktrees/feature/a", dirs); ok {
		t.Fatal("a sibling with a longer name is not inside")
	}
}
