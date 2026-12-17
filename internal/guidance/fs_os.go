package guidance

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// OSFS returns the production [FS]: the real filesystem, confined to the
// two anchors a scan legitimately reads — the project root passed as
// root, and the operator's own home directory (the ScopeUser anchor).
// Everything else is refused with [ErrOutsideAnchors], so no rule glob,
// no "**" walk and no SYMLINK can be talked into reading outside those
// trees.
//
// Each anchor is registered twice when it needs to be: as the caller
// spelled it, and as it resolves once its own symlinks are followed (a
// home directory behind a link, macOS's /tmp → /private/tmp). Without
// that second spelling a perfectly legitimate file under a symlinked
// anchor would be refused by its own containment check.
//
// Pass root == "" to disable containment entirely; the caller is then
// responsible for every path it hands in.
//
// A value is meant for one scan (or one inventory) and then dropped: it
// remembers where each directory it listed resolves (see dirMemo), so a
// directory swapped for a link after that is judged by the next value.
// Every file and every link is still resolved afresh on each call.
//
// This is the ONLY file in the package that imports os. The boundary is
// pinned by TestNoForbiddenImports, so a future convenience os.ReadFile
// elsewhere in the package fails the test gate rather than quietly
// turning a pure package into an I/O package (CLAUDE.md rule #1).
func OSFS(root string) FS {
	o := osFS{dirs: newDirMemo()}
	if r := normalizeRoot(root); r != "" {
		o.addAnchor(r)
		if home, err := os.UserHomeDir(); err == nil {
			o.addAnchor(normalizeRoot(home))
		}
	}
	return o
}

// OSFSProject is OSFS confined to the project root ALONE - no home anchor
// (security review 2026-09-27, SR27-A3). A project-scope pass must use it: a
// repository controls its own tree, so with home as a second anchor a
// committed `CLAUDE.md -> ../../../.pgpass` symlink resolved "inside" an
// anchor and the target file's first line became a stored description served
// to agents over MCP. Only the user-scope pass (whose anchor IS home) may read
// under home. Pass root == "" to disable containment, as with OSFS.
func OSFSProject(root string) FS {
	o := osFS{dirs: newDirMemo()}
	if r := normalizeRoot(root); r != "" {
		o.addAnchor(r)
	}
	return o
}

type osFS struct {
	// roots is the allow-list. Empty means containment is disabled.
	roots []string
	// dirs remembers resolved directories for this value's lifetime; nil
	// resolves every path from scratch.
	dirs *dirMemo
}

// dirMemo maps a directory path, as the scan spells it, to where it
// resolved. A "**" walk lists every directory to a depth of four and then
// stats each candidate file in it; resolving each of those paths from the
// volume root through filepath.EvalSymlinks cost one lstat per path
// component, twice per directory, which on a slow mount (WSL reading
// /mnt/c) was most of a scan. With the parent's resolution remembered, a
// path costs one lstat of its last component.
//
// Only directories are remembered. A file, a link and anything that is not
// a plain directory or a plain file is resolved by EvalSymlinks on every
// call, as before, so a file swapped for a link escaping the anchors is
// refused on the very next read.
type dirMemo struct {
	mu   sync.Mutex
	real map[string]string
}

func newDirMemo() *dirMemo { return &dirMemo{real: map[string]string{}} }

func (m *dirMemo) get(p string) (string, bool) {
	if m == nil {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.real[p]
	return r, ok
}

func (m *dirMemo) put(p, real string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.real[p] = real
	m.mu.Unlock()
}

// osLstat and osEvalSymlinks are the resolution calls of osFS. They are
// variables only so a test can count them.
var (
	osLstat        = os.Lstat
	osEvalSymlinks = filepath.EvalSymlinks
)

// addAnchor registers one allowed tree, plus its fully-resolved spelling
// when the two differ.
func (o *osFS) addAnchor(p string) {
	o.appendAnchor(p)
	if p == "" {
		return
	}
	if real, err := filepath.EvalSymlinks(filepath.FromSlash(p)); err == nil {
		o.appendAnchor(normalizeRoot(filepath.ToSlash(real)))
		// The anchor is where the memo's walks start (dirState).
		o.dirs.put(p, real)
	}
}

func (o *osFS) appendAnchor(p string) {
	if p == "" {
		return
	}
	for _, existing := range o.roots {
		if existing == p {
			return
		}
	}
	o.roots = append(o.roots, p)
}

// contained reports whether p sits under one of the configured anchors.
func (o osFS) contained(p string) bool {
	if len(o.roots) == 0 {
		return true
	}
	clean := normalizeRoot(filepath.ToSlash(filepath.Clean(filepath.FromSlash(p))))
	for _, r := range o.roots {
		if clean == r || strings.HasPrefix(clean, r+"/") {
			return true
		}
	}
	return false
}

func (o osFS) guard(op, p string) error {
	if o.contained(p) {
		return nil
	}
	return &fs.PathError{Op: op, Path: p, Err: ErrOutsideAnchors}
}

// resolve maps a requested path onto the real path a syscall may touch.
//
// Containment is checked TWICE: lexically, on what the caller asked for,
// and again on what the path actually IS once every symlink along it has
// been followed. The second check is the load-bearing one — `ln -s
// ~/.env CLAUDE.md` inside a cloned repo is lexically a project file and
// physically the operator's credentials, and Stat/ReadFile follow the
// link. A path that escapes is refused with [ErrOutsideAnchors], which
// the scanner surfaces in Result.Errors rather than swallowing.
//
// A dangling link (or a plain missing path) is fs.ErrNotExist — the
// ordinary "this rule does not apply here" case every caller handles.
func (o osFS) resolve(op, p string) (string, error) {
	if err := o.guard(op, p); err != nil {
		return "", err
	}
	host := filepath.FromSlash(p)
	if len(o.roots) == 0 {
		return host, nil
	}
	if real, ok, err := o.resolveUnderKnownDir(op, p); ok {
		return real, err
	}
	real, err := osEvalSymlinks(host)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist}
		}
		return "", err
	}
	if !o.contained(filepath.ToSlash(real)) {
		// The resolved target is deliberately NOT echoed: the refusal is
		// about the path the scan asked for, and naming the target would
		// print the very secret the escape was pointing at.
		return "", &fs.PathError{Op: op, Path: p, Err: ErrOutsideAnchors}
	}
	if op == "readdir" {
		o.dirs.put(p, real)
	}
	return real, nil
}

// resolveUnderKnownDir resolves p through the remembered resolution of its
// parent directory with one lstat of p's last component: a missing
// component is fs.ErrNotExist, a plain file or directory resolves to the
// parent's resolution joined with its name, and a directory is remembered
// in turn. ok is false (resolve as before, with EvalSymlinks) for every
// other case: a parent that cannot be resolved this way, a link, an entry
// with any other type bit, or any other lstat error. The containment check
// runs on the joined path exactly as on an EvalSymlinks result.
func (o osFS) resolveUnderKnownDir(op, p string) (real string, ok bool, err error) {
	parent, name, split := splitLast(p)
	if !split {
		return "", false, nil
	}
	realParent, st := o.dirState(parent)
	switch st {
	case dirMissing:
		return "", true, &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist}
	case dirUnknown:
		return "", false, nil
	}
	cand := filepath.Join(realParent, name)
	fi, lerr := osLstat(cand)
	switch {
	case errors.Is(lerr, fs.ErrNotExist):
		return "", true, &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist}
	case lerr != nil:
		return "", false, nil
	case fi.Mode().Type() != 0 && fi.Mode().Type() != fs.ModeDir:
		// A link, or a directory or file with any other type bit (a
		// Windows junction reads as an irregular directory).
		return "", false, nil
	}
	if !o.contained(filepath.ToSlash(cand)) {
		return "", true, &fs.PathError{Op: op, Path: p, Err: ErrOutsideAnchors}
	}
	if fi.Mode().Type() == fs.ModeDir {
		o.dirs.put(p, cand)
	}
	return cand, true, nil
}

// dirStatus is what dirState learned about a directory path.
type dirStatus int

const (
	// dirUnknown: not resolvable through the memo (resolve as before).
	dirUnknown dirStatus = iota
	// dirKnown: a plain directory, resolved.
	dirKnown
	// dirMissing: a component does not exist under a resolved directory,
	// so nothing under the path exists either.
	dirMissing
)

// dirState resolves directory p through the memo: p itself when it is
// remembered, else its parent's state, walked up to a remembered directory
// (an anchor is remembered from the start) and down again one lstat per
// component. Only plain directories are followed; a link or any other entry
// leaves the path unknown.
func (o osFS) dirState(p string) (string, dirStatus) {
	if r, ok := o.dirs.get(p); ok {
		return r, dirKnown
	}
	parent, name, split := splitLast(p)
	if !split {
		return "", dirUnknown
	}
	rp, st := o.dirState(parent)
	if st != dirKnown {
		return "", st
	}
	cand := filepath.Join(rp, name)
	fi, err := osLstat(cand)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", dirMissing
	case err != nil || fi.Mode().Type() != fs.ModeDir || !o.contained(filepath.ToSlash(cand)):
		return "", dirUnknown
	}
	o.dirs.put(p, cand)
	return cand, dirKnown
}

// splitLast splits a slash path into its parent and last component; false
// when there is no last component to split off (a root, ".", "..").
func splitLast(p string) (parent, name string, ok bool) {
	parent, name = path.Dir(p), path.Base(p)
	if parent == p || name == "." || name == ".." || name == "/" || name == "" {
		return "", "", false
	}
	return parent, name, true
}

// Glob expands a filepath.Glob pattern and drops anything outside the
// anchors. Scan does not use it — it runs its own depth-capped, "**"
// aware walker (see expand) so every FS implementation behaves
// identically — but it is part of the seam for callers that want raw
// expansion.
func (o osFS) Glob(pattern string) ([]string, error) {
	hits, err := filepath.Glob(filepath.FromSlash(pattern))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		h = filepath.ToSlash(h)
		if _, err := o.resolve("glob", h); err != nil {
			continue
		}
		out = append(out, h)
	}
	return out, nil
}

func (o osFS) ReadDir(p string) ([]fs.DirEntry, error) {
	real, err := o.resolve("readdir", p)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(real)
}

func (o osFS) Stat(p string) (fs.FileInfo, error) {
	real, err := o.resolve("stat", p)
	if err != nil {
		return nil, err
	}
	return os.Stat(real)
}

func (o osFS) ReadFile(p string) ([]byte, error) {
	real, err := o.resolve("open", p)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(real)
}
