package agentconfigsvc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// linkMemo remembers, for ONE whole-node read (one EffectiveLayers or one
// Inventory call), the file-system answers projectLinkEscapes needs again
// and again: a read checks every project-scope file of every tool for every
// recent project, and each check resolved the project root and walked the
// file's path from the volume root once more. On a node whose projects sit
// on a slow mount (WSL reading /mnt/c) that was tens of thousands of stat
// calls per read.
//
// A memo lives only as long as the call that made it (Service.withLinkMemo)
// and is never shared between calls, so a link or a file created or removed
// between two reads is seen by the next one: a security reading (the
// managed-integrity config layers, the inventory) never runs on an answer
// an earlier reading remembered. Within one call the answers are the ones
// the uncached functions would give, in the same order of evaluation.
//
// What it holds:
//   - roots: filepath.EvalSymlinks of each project root (or the lexical root
//     when that fails, as projectLinkCheck does).
//   - steps: the state of the top-level write-path walk (walkWritePath) after
//     each lexical prefix of a rooted path, so a second path under the same
//     directories starts where the first left off.
type linkMemo struct {
	mu    sync.Mutex
	roots map[string]string
	steps map[string]walkStep
}

// walkStep is the walk state after one lexical prefix.
type walkStep struct {
	cur     string
	hops    int
	missing bool // a component on the way did not exist
	st      resolveStatus
}

func newLinkMemo() *linkMemo {
	return &linkMemo{roots: map[string]string{}, steps: map[string]walkStep{}}
}

// withLinkMemo returns a copy of s whose project link checks share one
// fresh memo. The copy is for one call only.
func (s *Service) withLinkMemo() *Service {
	c := *s
	c.links = newLinkMemo()
	return &c
}

// projectLinkEscapes is the package function of the same name, answered
// through the call's memo when there is one.
func (s *Service) projectLinkEscapes(path, project string) bool {
	if s.links == nil {
		return projectLinkEscapes(path, project)
	}
	return errors.Is(s.links.check(path, project), errProjectLinkEscapes)
}

// check is projectLinkCheck through the memo.
func (m *linkMemo) check(path, project string) error {
	if project == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, st := m.resolve(path)
	switch st {
	case resolveTooDeep:
		return errProjectLinkEscapes
	case resolveFailed:
		return fmt.Errorf("%w: %s", errProjectPathUnresolved, path)
	}
	root, ok := m.roots[project]
	if !ok {
		r, err := linkEvalSymlinks(project)
		if err != nil {
			r = filepath.Clean(project)
		}
		root = r
		m.roots[project] = root
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errProjectLinkEscapes
	}
	return nil
}

// resolve is resolveWritePath through the memo. The uncached function asks
// filepath.EvalSymlinks first and walks only when that reports a missing
// path. Here the memoized walk goes first: when it met a missing component,
// EvalSymlinks on the same path cannot succeed (it walks the same physical
// components and stops at the first missing one), so the uncached function
// would have returned this same walk. In every other case (every component
// exists, or the walk failed or ran out of link hops) the uncached function
// runs as before, so its answer is the one returned.
func (m *linkMemo) resolve(path string) (string, resolveStatus) {
	if _, _, rooted := splitRooted(path); rooted {
		if w := m.walk(path); w.st == resolveOK && w.missing {
			return w.cur, resolveOK
		}
	}
	return resolveWritePath(path)
}

// walk is walkWritePath for a rooted path from its volume root, one
// component at a time, reusing and recording the state after each lexical
// prefix. A link met on the way is followed by the uncached walkWritePath,
// sharing the hop budget, exactly as the uncached walk does.
func (m *linkMemo) walk(p string) walkStep {
	vol, rest, _ := splitRooted(p)
	w := walkStep{cur: vol + string(filepath.Separator), hops: maxLinkHops, st: resolveOK}
	key := vol
	for _, c := range strings.FieldsFunc(rest, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(uint8(r)) }) {
		key += string(filepath.Separator) + c
		if got, ok := m.steps[key]; ok {
			w = got
		} else {
			w = walkOne(w, c)
			m.steps[key] = w
		}
		if w.st != resolveOK {
			return w
		}
	}
	return w
}

// walkOne advances a walk state by one component, as one turn of
// walkWritePath's loop does.
func walkOne(w walkStep, c string) walkStep {
	switch c {
	case ".":
		return w
	case "..":
		w.cur = filepath.Dir(w.cur)
		return w
	}
	next := filepath.Join(w.cur, c)
	fi, err := linkLstat(next)
	if errors.Is(err, fs.ErrNotExist) {
		w.cur, w.missing = next, true
		return w
	}
	if err != nil {
		w.st = resolveFailed
		return w
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		w.cur = next
		return w
	}
	target, err := os.Readlink(next)
	if err != nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			w.st = resolveFailed
			return w
		}
		w.cur = next
		return w
	}
	if w.hops--; w.hops < 0 {
		w.st = resolveTooDeep
		return w
	}
	resolved, st := walkWritePath(w.cur, target, &w.hops)
	if st != resolveOK {
		w.st = st
		return w
	}
	w.cur = resolved
	return w
}
