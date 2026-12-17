//go:build !sbo_omit_security

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/git"
	"github.com/marmutapp/superbased-observer/internal/scanroot"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_gone_files.go is the one rule every scanner that closes by file
// applies after a complete full run of a project's main checkout (lane
// sec-findings-close):
//
//   - an open finding of the run's driver sighted at a file in another
//     checkout inside the project folder (a linked git worktree the scans
//     now leave out, internal/scanroot) closes as not reproduced with
//     store.SecClosedOtherCheckout;
//   - one sighted at a file that exists in no checkout of the repository
//     closes with store.SecClosedFileRemoved, the detail the native
//     post-write and commit scans' deletion close uses (securityDeletedGone).
//     Not the main one and not any linked worktree git lists: a run of a
//     linked worktree's checkout records its findings on the main project
//     at the same relative paths (secscan.Target.CheckoutRoot), and a
//     sighting does not say which checkout it came from, so a file another
//     checkout still holds is not proven removed;
//   - a "[worktree:<key>]/" sighting (a post-write in an out-of-tree
//     worktree) is left to that worktree's own rule
//     (store.WorktreeSightingGone);
//   - a file that exists but the run did not read stays open, and so does
//     every file when the root cannot be read or the repository's worktree
//     listing could not be read whole (a worktree on an unmounted drive may
//     hold it: unknown, never absent).
//
// Every open sighting is read, in pages, so no finding is left out by a
// fixed list size.

// otherCheckoutsMaxEntries bounds the search for other checkouts in one
// project; past it the folders found so far are still left out.
const otherCheckoutsMaxEntries = 500_000

// otherCheckoutsTTL is how long one search is reused: the steps of one
// "Scan now" job (rules, workflows, dependencies, code, IaC) share it.
const otherCheckoutsTTL = 2 * time.Minute

var otherCheckoutsMemo struct {
	sync.Mutex
	at   map[string]time.Time
	dirs map[string][]string
}

// securityOtherCheckouts returns the folders inside checkout that are other
// checkouts (scanroot.OtherCheckouts over the folder on disk), as slash
// paths relative to it, sorted.
func securityOtherCheckouts(checkout string) []string {
	if checkout == "" {
		return nil
	}
	key := filepath.Clean(checkout)
	m := &otherCheckoutsMemo
	m.Lock()
	if at, ok := m.at[key]; ok && time.Since(at) < otherCheckoutsTTL {
		dirs := m.dirs[key]
		m.Unlock()
		return dirs
	}
	m.Unlock()
	dirs, _ := scanroot.OtherCheckouts(os.DirFS(key), func(rel string) (scanroot.GitFile, bool) {
		return readCheckoutGitFile(filepath.Join(key, filepath.FromSlash(rel)))
	}, otherCheckoutsMaxEntries)
	sort.Strings(dirs)
	m.Lock()
	if m.at == nil {
		m.at, m.dirs = map[string]time.Time{}, map[string][]string{}
	}
	m.at[key], m.dirs[key] = time.Now(), dirs
	m.Unlock()
	return dirs
}

// targetCheckout is the folder a run of t reads: its checkout, else the
// project root.
func targetCheckout(t secscan.Target) string {
	if t.CheckoutRoot != "" {
		return t.CheckoutRoot
	}
	return t.ProjectRoot
}

// readCheckoutGitFile reads the `.git` file of folder dir: its gitdir
// pointer, and whether the folder it names holds git's commondir file.
func readCheckoutGitFile(dir string) (scanroot.GitFile, bool) {
	f, err := os.Open(filepath.Join(dir, ".git")) //nolint:gosec // G304: the `.git` file of a folder inside a recorded project, read capped
	if err != nil {
		return scanroot.GitFile{}, false
	}
	defer func() { _ = f.Close() }()
	body, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return scanroot.GitFile{}, false
	}
	g := scanroot.GitFile{Pointer: scanroot.ParseGitFile(string(body))}
	if g.Pointer == "" {
		return g, true
	}
	admin := filepath.FromSlash(g.Pointer)
	if !filepath.IsAbs(admin) {
		admin = filepath.Join(dir, admin)
	}
	if fi, err := os.Stat(filepath.Join(admin, "commondir")); err == nil && fi.Mode().IsRegular() { //nolint:gosec // G703: an existence check of git's own marker file
		g.Commondir = true
	}
	return g, true
}

// openSightingPaths lists the distinct paths of the driver's open findings
// of class in the project, every page of them.
func openSightingPaths(ctx context.Context, st *store.Store, rootHash, driver string, class store.SecRescanClass) ([]string, error) {
	const page = 500
	q := store.SecRescanQuery{Driver: driver, Classes: []store.SecRescanClass{class}, RootHashes: []string{rootHash}, Limit: page}
	seen := map[string]bool{}
	var out []string
	for {
		rows, err := st.SecRescanSightings(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if !seen[r.Path] {
				seen[r.Path] = true
				out = append(out, r.Path)
			}
		}
		if len(rows) < page {
			sort.Strings(out)
			return out, nil
		}
		q.After = rows[len(rows)-1]
	}
}

// fileGoneState is what the rule says of one open sighting's file.
type fileGoneState int

const (
	// fileInProject: the file is in a checkout of the repository (for the
	// main one the run's read list decides), or it cannot be proven gone;
	// it stays as it is.
	fileInProject fileGoneState = iota
	// fileOtherCheckout: inside a folder the scans leave out.
	fileOtherCheckout
	// fileRemoved: in no checkout of the repository.
	fileRemoved
)

// goneFilesEnv is what the rule reads of one project, once per run.
type goneFilesEnv struct {
	root   string
	others []string
	// worktrees are the repository's linked worktree checkouts git lists;
	// complete is false when that listing could not be read whole.
	worktrees []string
	complete  bool
}

// newGoneFilesEnv reads the project's linked worktrees.
func newGoneFilesEnv(root string, others []string) goneFilesEnv {
	l := git.ListLinkedWorktrees(root, 200)
	complete := l.Complete
	if !complete && len(l.Pointed) == 0 && !isDirPath(filepath.Join(root, ".git", "worktrees")) {
		// Not a git repository, or one with no linked worktree: nothing
		// else can hold the file.
		complete = true
	}
	return goneFilesEnv{root: root, others: others, worktrees: l.Pointed, complete: complete}
}

func isDirPath(p string) bool {
	fi, err := os.Stat(p) //nolint:gosec // G703: an existence check under a recorded project root
	return err == nil && fi.IsDir()
}

// state applies the rule to one sighting path.
func (e goneFilesEnv) state(p string) fileGoneState {
	if _, _, ok := store.SplitWorktreeSighting(p); ok {
		return fileInProject // an out-of-tree worktree's own rule decides
	}
	if _, in := scanroot.InOtherCheckout(p, e.others); in {
		return fileOtherCheckout
	}
	if !securityFileDeleted(e.root, p) || !e.complete {
		return fileInProject
	}
	for _, w := range e.worktrees {
		if _, err := os.Lstat(filepath.Join(w, filepath.FromSlash(p))); err == nil { //nolint:gosec // G703: an existence check in a linked worktree of the project
			return fileInProject
		}
	}
	return fileRemoved
}

// fullRunGone is the rule's close for one complete full run of the main
// checkout at root: per class, the driver's open sightings at files in
// another checkout or in no checkout, in chunks the store accepts.
func fullRunGone(ctx context.Context, st *store.Store, root, driver string, others []string, classes ...store.SecRescanClass) []secsvc.Gone {
	if st == nil || root == "" {
		return nil
	}
	env := newGoneFilesEnv(root, others)
	hash := secposture.ProjectRootHash(root)
	var out []secsvc.Gone
	for _, c := range classes {
		paths, err := openSightingPaths(ctx, st, hash, driver, c)
		if err != nil {
			continue
		}
		var removed, other []string
		for _, p := range paths {
			switch env.state(p) {
			case fileRemoved:
				removed = append(removed, p)
			case fileOtherCheckout:
				other = append(other, p)
			}
		}
		out = append(out, goneChunked(c, removed, store.SecClosedFileRemoved)...)
		out = append(out, goneChunked(c, other, store.SecClosedOtherCheckout)...)
	}
	return out
}

// goneChunked splits paths into closes of at most maxGonePaths each.
func goneChunked(c store.SecRescanClass, paths []string, detail string) []secsvc.Gone {
	var out []secsvc.Gone
	for len(paths) > 0 {
		n := min(len(paths), maxGonePaths)
		out = append(out, secsvc.Gone{Pack: c.Pack, RulePrefixes: c.RulePrefixes, Paths: paths[:n], Detail: detail})
		paths = paths[n:]
	}
	return out
}

// withGone adds closes to g (which may close nothing itself).
func withGone(g secsvc.Gone, more ...secsvc.Gone) secsvc.Gone {
	g.Also = append(g.Also, more...)
	return g
}

// maxGonePaths is the store's cap on one close (store.CloseGoneSecFindings).
const maxGonePaths = 256
