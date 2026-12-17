package scanroot

import (
	"errors"
	"io/fs"
	"path"
	"strings"
)

// checkouts.go is the second rule scanroot owns: which folders inside a
// project are other checkouts, left out of every scan of the project (lane
// sec-findings-close). A linked git worktree inside the project folder (an
// AI tool's `.claude/worktrees/<name>/`, a `git worktree add` under the
// repository) is another checkout of the repository, with its own files and
// its own old lock files: scanning it as part of the project repeats the
// main checkout's findings and keeps stale ones open. A git submodule is
// part of the project and stays in. Every scanner walk (both dependency
// engines, Opengrep, IaC, the native rules and the licence walk) applies
// this one rule.

// Kind is what a folder's `.git` FILE makes it.
type Kind string

// The Kind values.
const (
	// KindNone: the `.git` file holds no gitdir pointer.
	KindNone Kind = ""
	// KindLinkedWorktree: a linked worktree, another checkout of a
	// repository. Left out of the project's scan.
	KindLinkedWorktree Kind = "linked_worktree"
	// KindSubmodule: a submodule, its git dir under a repository's
	// `modules/`. Part of the project.
	KindSubmodule Kind = "submodule"
	// KindSeparateGitDir: a checkout whose repository lives elsewhere
	// (`git clone --separate-git-dir`). Kept as part of the project, as
	// before this rule.
	KindSeparateGitDir Kind = "separate_git_dir"
)

// GitFile is what a folder's `.git` file says, read by the caller.
type GitFile struct {
	// Pointer is the file's gitdir value as written ("gitdir: X" gives X).
	Pointer string
	// Commondir reports that the directory the pointer names holds a
	// `commondir` file, which git writes only into a linked worktree's
	// admin folder. False when it is absent or could not be read.
	Commondir bool
}

// kindRules are walked top-down; the first that applies decides. A
// submodule's own linked worktree (`.git/modules/<sub>/worktrees/<name>`)
// is a linked worktree: its admin folder has a commondir, and its pointer's
// parent is `worktrees`.
var kindRules = []struct {
	kind  Kind
	apply func(g GitFile, segs []string) bool
}{
	{KindNone, func(_ GitFile, segs []string) bool { return len(segs) == 0 }},
	{KindLinkedWorktree, func(g GitFile, _ []string) bool { return g.Commondir }},
	{KindLinkedWorktree, func(_ GitFile, segs []string) bool {
		// The admin folder could not be read: git's layout decides, a
		// pointer into `<repository>/worktrees/<name>` that names no
		// `modules/` (a submodule called worktrees/... is a submodule).
		return len(segs) >= 2 && segs[len(segs)-2] == "worktrees" && !hasSegment(segs, "modules")
	}},
	{KindSubmodule, func(_ GitFile, segs []string) bool { return hasSegment(segs, "modules") }},
	{KindSeparateGitDir, func(GitFile, []string) bool { return true }},
}

// Classify applies the rule table to one `.git` file.
func Classify(g GitFile) Kind {
	segs := pointerSegments(g.Pointer)
	for _, r := range kindRules {
		if r.apply(g, segs) {
			return r.kind
		}
	}
	return KindSeparateGitDir
}

// LeftOut reports whether a folder of this kind is left out of the
// project's scan.
func LeftOut(k Kind) bool { return k == KindLinkedWorktree }

// ParseGitFile reads a `.git` file's gitdir pointer ("gitdir: X\n" gives
// X); "" when it holds none.
func ParseGitFile(body string) string {
	line, _, _ := strings.Cut(body, "\n")
	v, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

// pointerSegments are the pointer's path segments, slash-separated and
// cleaned (a Windows pointer's backslashes and drive letter read the same).
func pointerSegments(p string) []string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if p == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(path.Clean(p), "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

func hasSegment(segs []string, name string) bool {
	for _, s := range segs {
		if s == name {
			return true
		}
	}
	return false
}

// walkSkipNames are folders the search never enters: git's own data and
// package trees, which never hold a checkout of the project.
var walkSkipNames = map[string]bool{".git": true, "node_modules": true}

// errWalkCap stops the walk at its budget.
var errWalkCap = errors.New("scanroot: walk budget reached")

// OtherCheckouts walks the project's checkout (fsys, rooted at it) and
// returns the folders below the root that are left out of its scan (LeftOut
// of Classify), as slash paths relative to the root, in walk order. read
// gives the GitFile of a folder whose `.git` is a regular file (ok false
// when it cannot be read; such a folder stays in). The walk enters no
// `.git` or `node_modules` folder and nothing below a folder it leaves out,
// and visits at most maxEntries entries (0: no budget); complete is false
// when it stopped at the budget or a read error, and the folders found so
// far are still returned.
func OtherCheckouts(fsys fs.FS, read func(rel string) (GitFile, bool), maxEntries int) (dirs []string, complete bool) {
	entries := 0
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if p == "." {
				return werr
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entries++; maxEntries > 0 && entries > maxEntries {
			return errWalkCap
		}
		if !d.IsDir() || p == "." {
			return nil
		}
		if walkSkipNames[d.Name()] {
			return fs.SkipDir
		}
		fi, err := fs.Stat(fsys, p+"/.git")
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		g, ok := read(p)
		if ok && LeftOut(Classify(g)) {
			dirs = append(dirs, p)
			return fs.SkipDir
		}
		return nil
	})
	return dirs, err == nil
}

// InOtherCheckout returns the folder of dirs that holds rel (a slash path
// relative to the project root), and whether one does.
func InOtherCheckout(rel string, dirs []string) (string, bool) {
	rel = strings.TrimPrefix(path.Clean(strings.ReplaceAll(rel, `\`, "/")), "./")
	for _, d := range dirs {
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return d, true
		}
	}
	return "", false
}
