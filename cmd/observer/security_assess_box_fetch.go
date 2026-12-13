//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_fetch.go is the repository source of a box assessment: a
// repository at one pinned commit. A box made from the fetch profile (it reaches the
// git hosts and nothing else, and carries no secret) fetches that commit and packs the
// tree without its .git folder; this machine pulls the archive, unpacks it under rules
// of its own into a private folder, and deletes the box. From there the run is the run
// of a local folder: the same upload plan, the same scan box, the same secrets step
// and the same reference check against this machine's copy. The repository's code
// never runs in the fetch box, and git runs with no hook, no filter, no submodule and
// no symlink: what comes back is data, bounded and re-checked here.
//
// Ported from the fork's security_assess_box_fetch.go. The fetch box is read back like
// every other box (the fork read its words only), and its asked hosts are the plan's
// (the consent named them), narrowed when the extra hosts are off now.

const (
	// boxFetchWall bounds each git command of the fetch.
	boxFetchWall = 5 * time.Minute
	// boxFetchArchiveMax bounds the packed archive pulled from the box.
	boxFetchArchiveMax = 128 << 20
	// boxFetchNameMax bounds a path inside the archive.
	boxFetchNameMax = 1024
)

// boxSrcBase is the folder under the user's cache where a fetched tree lives for the
// length of one run.
func boxSrcBase() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no user cache directory: %w", err)
	}
	return filepath.Join(base, "superbased-observer", "box-src"), nil
}

// boxSrcDir is one run's folder for a fetched tree. A run id that is not one plain
// name is refused, so no id can name a folder outside the base.
func boxSrcDir(runID string) (string, error) {
	if runID == "" || runID == "." || runID == ".." || strings.ContainsAny(runID, `/\`) || strings.ContainsRune(runID, 0) {
		return "", errors.New("the run id is not a plain name")
	}
	base, err := boxSrcBase()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, runID), nil
}

// removeBoxSrc removes one run's fetched tree (the restart pass and a failed fetch).
func removeBoxSrc(runID string) {
	if d, err := boxSrcDir(runID); err == nil {
		_ = os.RemoveAll(d)
	}
}

// fetchTree makes the fetch box, fetches the commit, pulls and unpacks the tree and
// deletes the box. It returns "" or the closed reason every step reports.
func (r *assessBoxRun) fetchTree(ctx context.Context) string {
	l := r.leg(boxKindFetch)
	if !r.ensureOpen(ctx, l) {
		return l.code
	}
	// The hosts are the plan's (GitLab or Bitbucket only for a repository there, and
	// neither when the extra hosts are off: the plan refuses such a repository before
	// it gets here).
	hosts := r.narrowHosts(r.in.FetchHosts, "fetch")
	ask := secassess.BoxPostureAsk{Net: secassess.BoxNetLimited, AllowHosts: hosts, MinIsoRank: r.in.MinIsoRank}
	spec := makeSpec{
		Kind: boxKindFetch, Minutes: r.lifeFor(secassess.BoxFetchMinutes), Isolation: isoAsk(r.row.Several, r.in.MinIsoRank),
		Profile: secassess.BoxProfileFetch, AllowHosts: hosts,
	}
	// The fetch box is made, used and deleted before the other boxes exist, so the
	// account never holds more boxes of one run than it needs; the delete is on every
	// path (and does nothing for a box that was never made or already refused).
	defer r.deleteLeg(context.WithoutCancel(ctx), l)
	if !r.makeBox(ctx, l, spec, ask) {
		return l.code
	}
	fctx, sess := l.ctx, l.sess
	dest := path.Join(sess.L.Home, "fetch-src")
	archive := path.Join(sess.L.Home, "fetch.tgz")
	if reason := r.fetchCommit(fctx, sess, dest); reason != "" {
		return reason
	}
	pack := sess.Ex.Exec(fctx, extrun.Plan{
		Component: "security.assess.box", Path: "/bin/tar", Args: []string{"-C", dest, "--exclude=./.git", "-czf", archive, "."},
		Dir: sess.L.Home, Env: gitEnv(sess), Limits: extrun.Limits{Wall: boxFetchWall, StdoutBytes: 4096, StderrBytes: 4096},
	})
	if pack.StartErr != "" || pack.ExitCode != 0 || pack.KillReason != extrun.KillNone {
		return "fetch_failed"
	}
	data, err := sess.readFile(archive, boxFetchArchiveMax)
	if err != nil {
		return "fetch_failed"
	}
	return r.unpackTree(data)
}

// unpackTree unpacks the archive the fetch box returned into this run's private folder
// and tells the run which files of the repository it did not write: none is skipped
// without a trace, so the run records them at once (the assessment is then incomplete).
// It returns "" or the closed reason every step reports.
func (r *assessBoxRun) unpackTree(data []byte) string {
	dir, err := boxSrcDir(r.in.RunID)
	if err != nil {
		return "fetch_failed"
	}
	if err := os.RemoveAll(dir); err != nil {
		return "fetch_failed"
	}
	unscanned, err := unpackFetched(bytes.NewReader(data), dir, sandboxremote.DefaultManifestLimits)
	if err != nil {
		_ = os.RemoveAll(dir)
		if errors.Is(err, errFetchedOverCap) {
			// The reason stays fetch_failed; the cap text is static (no file name of the repository).
			slog.Warn("security.assess.box: the fetched repository is over the upload's caps", "why", err.Error())
		}
		return "fetch_failed"
	}
	r.srcRoot = dir
	if unscanned.Total > 0 && r.h.Unscanned != nil {
		r.h.Unscanned(unscanned)
	}
	return ""
}

// gitEnv is the environment of every command in the fetch box: nothing of the
// machine's, no prompt, no system or user configuration.
func gitEnv(s *boxSession) []string {
	return []string{
		"HOME=" + s.L.Home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ASKPASS=/bin/false",
	}
}

// gitFlags are passed to every git command: no hook, no filesystem monitor, no
// symlink written, no submodule, no file protocol.
var gitFlags = []string{
	"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false",
	"-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never", "-c", "submodule.recurse=false", "-c", "advice.detachedHead=false",
}

func (r *assessBoxRun) git(ctx context.Context, s *boxSession, dir string, args ...string) (string, bool) {
	f := s.Ex.Exec(ctx, extrun.Plan{
		Component: "security.assess.box", Path: "/usr/bin/git", Args: append(append([]string{}, gitFlags...), args...),
		Dir: dir, Env: gitEnv(s), Limits: extrun.Limits{Wall: boxFetchWall, StdoutBytes: 64 << 10, StderrBytes: 64 << 10},
	})
	ok := f.StartErr == "" && f.ExitCode == 0 && f.KillReason == extrun.KillNone
	return strings.TrimSpace(string(f.Stdout)), ok
}

// fetchCommit fetches the pinned commit into dest and checks it out detached. A host
// that will not hand out a commit by its name gets a fetch of its branches; what is
// checked out is checked to be the commit asked for, whatever the box says it did.
func (r *assessBoxRun) fetchCommit(ctx context.Context, s *boxSession, dest string) string {
	url, ok := secassess.BoxRepoURL(r.in.RepoURL)
	if !ok || !secassess.BoxIsCommit(r.in.Commit) {
		return "fetch_failed"
	}
	if _, ok := r.git(ctx, s, s.L.Home, "init", "-q", dest); !ok {
		return "fetch_failed"
	}
	if _, ok := r.git(ctx, s, dest, "remote", "add", "origin", url); !ok {
		return "fetch_failed"
	}
	if _, ok := r.git(ctx, s, dest, "fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", r.in.Commit); !ok {
		if _, ok := r.git(ctx, s, dest, "fetch", "-q", "--no-tags", "--no-recurse-submodules", "origin", "+refs/heads/*:refs/remotes/origin/*"); !ok {
			return "fetch_failed"
		}
	}
	if _, ok := r.git(ctx, s, dest, "checkout", "-q", "--detach", r.in.Commit); !ok {
		return "fetch_failed"
	}
	head, ok := r.git(ctx, s, dest, "rev-parse", "--verify", "HEAD")
	if !ok || !strings.EqualFold(head, r.in.Commit) {
		return "fetch_failed"
	}
	return ""
}

// errFetchedOverCap marks a repository the upload's caps do not hold (files, bytes, the
// bytes of one file or folders). Its text is static, so it may be logged; the run's
// reason stays the closed fetch_failed.
var errFetchedOverCap = errors.New("the repository is over the upload's caps")

// unpackFetched unpacks a gzipped tar of a repository's tree into dir. Only regular
// files and folders are made; a link or a device is skipped (the upload plan lists what
// is there). A regular file whose name holds a backslash, a control character or DEL, is
// too long, or is absolute or climbs out is never written either, and it is never
// skipped silently: every one is counted and the first secassess.BoxUnscannedKeep are
// returned by name (spelled out, with the closed reason), so the run says its assessment
// is incomplete. The caps are the upload's own: files, bytes and bytes per file, and the
// folders a tree may name (a folder entry costs an inode and a path walk, and holds no
// file the plan could list, so a tree of empty folders is held to the file cap too).
// Every folder counts once, the ones an entry names and the ones a name below it
// implies ("a/b/c.txt" makes "a" and "a/b"), so a deep tree cannot get around the cap.
func unpackFetched(src io.Reader, dir string, lim sandboxremote.ManifestLimits) (unscanned dashapi.BoxUnscanned, err error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return unscanned, err
	}
	defer func() { _ = zr.Close() }()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return unscanned, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return unscanned, err
	}
	defer func() { _ = root.Close() }()
	tr := tar.NewReader(zr)
	var files int
	var total int64
	made := map[string]struct{}{} // the folders made so far, by clean path
	mkdirAll := func(p string) error {
		for i := 1; i <= len(p); i++ {
			if i < len(p) && p[i] != '/' {
				continue
			}
			prefix := p[:i]
			if _, ok := made[prefix]; ok {
				continue
			}
			if made[prefix] = struct{}{}; len(made) > lim.MaxFiles {
				return fmt.Errorf("%w: it names more folders than the upload's file cap", errFetchedOverCap)
			}
		}
		return root.MkdirAll(p, 0o700)
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return unscanned, nil
		}
		if err != nil {
			return unscanned, err
		}
		name, why := fetchNameCheck(h.Name)
		if why != "" {
			// A file that is not written is never dropped without a trace: it is counted,
			// and the first ones are kept by name. A folder, a link or a device holds no
			// file's content (a file below a folder with such a name is an entry of its
			// own and is counted itself).
			if h.Typeflag == tar.TypeReg {
				unscanned.Total++
				if len(unscanned.Files) < secassess.BoxUnscannedKeep {
					unscanned.Files = append(unscanned.Files, dashapi.BoxUnscannedFile{Name: secassess.BoxUnscannedName(strings.TrimPrefix(h.Name, "./")), Why: why})
				}
			}
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if name != "." {
				if err := mkdirAll(name); err != nil {
					return unscanned, err
				}
			}
		case tar.TypeReg:
			if h.Size < 0 || h.Size > lim.MaxFileBytes {
				return unscanned, fmt.Errorf("%w: a file is over the %d byte cap", errFetchedOverCap, lim.MaxFileBytes)
			}
			files++
			total += h.Size
			if files > lim.MaxFiles || total > lim.MaxBytes {
				return unscanned, fmt.Errorf("%w: more files or bytes than the upload holds", errFetchedOverCap)
			}
			if d := path.Dir(name); d != "." {
				if err := mkdirAll(d); err != nil {
					return unscanned, err
				}
			}
			mode := os.FileMode(0o644)
			if h.FileInfo().Mode().Perm()&0o111 != 0 {
				mode = 0o755
			}
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return unscanned, err
			}
			n, cerr := io.Copy(f, io.LimitReader(tr, h.Size))
			if err := f.Close(); cerr == nil {
				cerr = err
			}
			if cerr != nil {
				return unscanned, cerr
			}
			if n != h.Size {
				return unscanned, errors.New("an archive entry is shorter than its header says")
			}
		}
	}
}

// cleanFetchedName makes an archive name a clean relative path, or says it is not.
func cleanFetchedName(n string) (string, bool) {
	c, why := fetchNameCheck(n)
	return c, why == ""
}

// fetchNameCheck makes an archive name a clean relative path, or says why it is not:
// the clean name and "", or "" and the closed reason (secassess.BoxUnscanned*) the file
// is not unpacked for. A name with more than one fault has the first of: a control
// character or DEL (NUL included), a backslash, too long, then any other (absolute, a
// climb, git's own folder).
func fetchNameCheck(n string) (clean, why string) {
	n = strings.TrimPrefix(n, "./")
	if n == "" || n == "." {
		return ".", ""
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", secassess.BoxUnscannedControl
		}
	}
	switch {
	case strings.Contains(n, "\\"):
		return "", secassess.BoxUnscannedBackslash
	case len(n) > boxFetchNameMax:
		return "", secassess.BoxUnscannedTooLong
	case strings.HasPrefix(n, "/"):
		return "", secassess.BoxUnscannedUnsafe
	}
	c := path.Clean(n)
	if c != strings.TrimSuffix(n, "/") || c == ".." || strings.HasPrefix(c, "../") || c == ".git" || strings.HasPrefix(c, ".git/") {
		return "", secassess.BoxUnscannedUnsafe
	}
	return c, ""
}
