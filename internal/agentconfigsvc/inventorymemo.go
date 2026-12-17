package agentconfigsvc

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/marmutapp/superbased-observer/internal/guidance"
)

// inventoryMemo shares the guidance scans of ONE Inventory call between its
// passes. Inventory runs a pass per installed tool for the user level and
// for each of up to InventoryMaxProjects project clones, and each pass
// called Instructions, which scanned the user scope again (a project pass
// then dropped every user-scope file) and walked the project tree again
// for each tool. With the memo the user scope is scanned once per tool and
// each project directory is listed once per call.
//
// It lives only as long as the Inventory call that made it and is never
// shared between calls, so a file created or removed between two
// inventories is in the next one. Within one call the answers are the ones
// the passes would have read, in the same order.
type inventoryMemo struct {
	mu       sync.Mutex
	user     map[string]userScan
	projects map[string]*dirMemoFS
	// home is the call's memo over the plain home file system, shared by
	// every tool's user-scope scan (a scan under relocation moves reads
	// through its own file system instead).
	home *dirMemoFS
	// reads and infos keep the call's file reads (readFile) and existence
	// checks (readFileInfo): about fifty tools read the same AGENTS.md,
	// settings and skill files of each project, once each per tool.
	reads map[string]readAnswer
	infos map[string]infoAnswer
	// kept counts the file bytes the call holds (reads and every dirMemoFS
	// of the call), bounded by inventoryKeepMaxBytes.
	kept atomic.Int64
}

// inventoryKeepMaxBytes bounds the file bytes one Inventory call keeps; past
// it a read goes to the file system every time, as before the memo.
const inventoryKeepMaxBytes = 32 << 20

// readAnswer is one readFile answer.
type readAnswer struct {
	b       []byte
	present bool
	err     error
}

// infoAnswer is one readFileInfo answer.
type infoAnswer struct {
	size    int64
	present bool
	err     error
}

// keep reserves n bytes of the call's bound, reporting whether they fit.
func keep(kept *atomic.Int64, n int) bool {
	if kept.Add(int64(n)) <= inventoryKeepMaxBytes {
		return true
	}
	kept.Add(-int64(n))
	return false
}

// readFile answers path once per call (read is the file system's answer).
// Every caller gets its own copy of the bytes.
func (m *inventoryMemo) readFile(path string, read func(string) ([]byte, bool, error)) ([]byte, bool, error) {
	m.mu.Lock()
	a, ok := m.reads[path]
	m.mu.Unlock()
	if ok {
		return bytes.Clone(a.b), a.present, a.err
	}
	b, present, err := read(path)
	if keep(&m.kept, len(b)) {
		m.mu.Lock()
		m.reads[path] = readAnswer{b: bytes.Clone(b), present: present, err: err}
		m.mu.Unlock()
	}
	return b, present, err
}

// readFileInfo answers path once per call (stat is the file system's answer).
func (m *inventoryMemo) readFileInfo(path string, stat func(string) (int64, bool, error)) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.infos[path]; ok {
		return a.size, a.present, a.err
	}
	size, present, err := stat(path)
	m.infos[path] = infoAnswer{size: size, present: present, err: err}
	return size, present, err
}

// userScan is one tool's user-scope scan and the relocation moves it was
// scanned under.
type userScan struct {
	moves []anchorMove
	files []guidance.File
}

func newInventoryMemo() *inventoryMemo {
	return &inventoryMemo{
		user: map[string]userScan{}, projects: map[string]*dirMemoFS{},
		reads: map[string]readAnswer{}, infos: map[string]infoAnswer{},
	}
}

// guidanceScan and newProjectFS are the guidance calls of Instructions.
// They are variables only so a test can count the scans and listings.
var (
	guidanceScan = guidance.Scan
	newProjectFS = guidance.OSFSProject
	newHomeFS    = guidance.OSFS
)

// userScopeFiles scans tool's user scope (opts already user-scope only)
// through fsys, or returns the call's earlier scan of the same tool under
// the same relocation moves. A scan that failed is not kept, so a later
// pass scans again as it did before.
func (s *Service) userScopeFiles(ctx context.Context, tool string, fsys guidance.FS, opts guidance.Options, moves []anchorMove) []guidance.File {
	if m := s.inv; m != nil {
		m.mu.Lock()
		got, ok := m.user[tool]
		m.mu.Unlock()
		if ok && sameMoves(got.moves, moves) {
			return got.files
		}
	}
	res, err := guidanceScan(ctx, s.o.Home, fsys, opts)
	if err != nil {
		return nil
	}
	if m := s.inv; m != nil {
		m.mu.Lock()
		m.user[tool] = userScan{moves: moves, files: res.Files}
		m.mu.Unlock()
	}
	return res.Files
}

// projectFS is the file system a project scan reads: within an Inventory
// call, one directory-listing memo per project shared by every tool's
// scan; otherwise the plain project file system.
func (s *Service) projectFS(project string) guidance.FS {
	m := s.inv
	if m == nil {
		return newProjectFS(project)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.projects[project]
	if !ok {
		f = newDirMemoFS(newProjectFS(project))
		f.kept = &m.kept
		m.projects[project] = f
	}
	return f
}

// homeFS is the file system a user-scope scan with no relocation reads:
// within an Inventory call, one memo shared by every tool's scan; otherwise
// the plain home file system.
func (s *Service) homeFS() guidance.FS {
	m := s.inv
	if m == nil {
		return newHomeFS(s.o.Home)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.home == nil {
		m.home = newDirMemoFS(newHomeFS(s.o.Home))
		m.home.kept = &m.kept
	}
	return m.home
}

// sameMoves reports whether two relocation move lists are the same.
func sameMoves(a, b []anchorMove) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].from != b[i].from || a[i].to != b[i].to || len(a[i].rows) != len(b[i].rows) {
			return false
		}
		for id := range a[i].rows {
			if !b[i].rows[id] {
				return false
			}
		}
	}
	return true
}

// dirMemoFS keeps each directory listing, each Stat answer and each file
// read (and their errors) for the rest of one Inventory call; file bytes
// only within the call's bound (kept), past which ReadFile goes to the file
// system every time.
//
// A Stat is answered from the listing of its parent directory when the
// listing does not hold the name: fs.ErrNotExist, with no system call. The
// scans probe the same handful of names (instruction files, rule and skill
// folders) in every directory of every project, once per installed tool,
// and almost none of them exist; on the operator's node (about fifty tools,
// fifty projects, Windows folders over /mnt/c) those probes were 8 to 15% of
// the daemon's CPU (lane node-cpu-2). The parent is listed once per call,
// through the same memo the scans' own listings use. A name the listing
// holds, in any letter case (a case-insensitive file system finds it), a
// listing that failed for any reason but the directory not existing, and a
// path with no parent all go to the file system as before, so every answer
// is the one the file system would have given within the call.
type dirMemoFS struct {
	guidance.FS
	mu    sync.Mutex
	dirs  map[string]dirListing
	stats map[string]statAnswer
	files map[string]fileAnswer
	// kept is the call's bound on kept file bytes (inventoryMemo.kept); nil
	// keeps none.
	kept *atomic.Int64
}

func newDirMemoFS(f guidance.FS) *dirMemoFS {
	return &dirMemoFS{FS: f, dirs: map[string]dirListing{}, stats: map[string]statAnswer{}, files: map[string]fileAnswer{}}
}

// fileAnswer is one ReadFile answer.
type fileAnswer struct {
	b   []byte
	err error
}

// ReadFile reads p once per call while the call's bound allows. Every
// caller gets its own copy of the bytes.
func (d *dirMemoFS) ReadFile(p string) ([]byte, error) {
	d.mu.Lock()
	a, ok := d.files[p]
	d.mu.Unlock()
	if ok {
		return bytes.Clone(a.b), a.err
	}
	b, err := d.FS.ReadFile(p)
	if d.kept != nil && keep(d.kept, len(b)) {
		d.mu.Lock()
		d.files[p] = fileAnswer{b: bytes.Clone(b), err: err}
		d.mu.Unlock()
	}
	return b, err
}

type dirListing struct {
	entries []fs.DirEntry
	err     error
	// names holds the listing's names case-folded (foldName), built on
	// first use.
	names map[string]struct{}
}

type statAnswer struct {
	fi  fs.FileInfo
	err error
}

// ReadDir lists p once per call.
func (d *dirMemoFS) ReadDir(p string) ([]fs.DirEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.listLocked(p)
	return l.entries, l.err
}

// listLocked returns p's listing, listing it on first use. Caller holds d.mu.
func (d *dirMemoFS) listLocked(p string) dirListing {
	if l, ok := d.dirs[p]; ok {
		return l
	}
	entries, err := d.FS.ReadDir(p)
	l := dirListing{entries: entries, err: err}
	d.dirs[p] = l
	return l
}

// Stat answers p once per call, from its parent's listing when that shows p
// does not exist (see dirMemoFS).
func (d *dirMemoFS) Stat(p string) (fs.FileInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a, ok := d.stats[p]; ok {
		return a.fi, a.err
	}
	if d.absentLocked(p) {
		a := statAnswer{err: &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}}
		d.stats[p] = a
		return a.fi, a.err
	}
	fi, err := d.FS.Stat(p)
	d.stats[p] = statAnswer{fi: fi, err: err}
	return fi, err
}

// absentLocked reports whether the call's listing of p's parent shows that p
// does not exist: the parent does not exist, or its listing holds no entry
// of p's name in any letter case. Caller holds d.mu.
func (d *dirMemoFS) absentLocked(p string) bool {
	parent, name := path.Dir(p), path.Base(p)
	if parent == p || name == "." || name == ".." || name == "/" || name == "" {
		return false
	}
	if !strings.Contains(parent, "/") {
		// A parent with no slash ("." or a bare name, or a bare Windows
		// drive "C:", which names the drive's current directory): leave it
		// to the file system. A parent with one is listed through this same
		// file system, so its listing answers for the same root as Stat.
		return false
	}
	l := d.listLocked(parent)
	if l.err != nil {
		return errors.Is(l.err, fs.ErrNotExist)
	}
	if l.names == nil {
		l.names = make(map[string]struct{}, len(l.entries))
		for _, e := range l.entries {
			l.names[foldName(e.Name())] = struct{}{}
		}
		d.dirs[parent] = l
	}
	_, held := l.names[foldName(name)]
	return !held
}

// foldName maps every rune of s to the smallest rune of its case-folding
// orbit, so two names fold alike exactly when strings.EqualFold holds.
func foldName(s string) string {
	return strings.Map(func(r rune) rune {
		f := r
		for c := unicode.SimpleFold(r); c != r; c = unicode.SimpleFold(c) {
			if c < f {
				f = c
			}
		}
		return f
	}, s)
}
