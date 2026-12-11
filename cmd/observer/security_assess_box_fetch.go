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
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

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
	dir, err := boxSrcDir(r.in.RunID)
	if err != nil {
		return "fetch_failed"
	}
	if err := os.RemoveAll(dir); err != nil {
		return "fetch_failed"
	}
	if err := unpackFetched(bytes.NewReader(data), dir, sandboxremote.DefaultManifestLimits); err != nil {
		_ = os.RemoveAll(dir)
		return "fetch_failed"
	}
	r.srcRoot = dir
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

// unpackFetched unpacks a gzipped tar of a repository's tree into dir. Only regular
// files and folders are made; a link, a device or a name that is absolute, climbs out,
// holds a control character or is too long is skipped (the upload plan lists what is
// there). The caps are the upload's own.
func unpackFetched(src io.Reader, dir string, lim sandboxremote.ManifestLimits) error {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tr := tar.NewReader(zr)
	var files int
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name, ok := cleanFetchedName(h.Name)
		if !ok {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if name != "." {
				if err := root.MkdirAll(name, 0o700); err != nil {
					return err
				}
			}
		case tar.TypeReg:
			if h.Size < 0 || h.Size > lim.MaxFileBytes {
				return fmt.Errorf("a file is over the %d byte cap", lim.MaxFileBytes)
			}
			files++
			total += h.Size
			if files > lim.MaxFiles || total > lim.MaxBytes {
				return errors.New("the repository is over the upload's caps")
			}
			if d := path.Dir(name); d != "." {
				if err := root.MkdirAll(d, 0o700); err != nil {
					return err
				}
			}
			mode := os.FileMode(0o644)
			if h.FileInfo().Mode().Perm()&0o111 != 0 {
				mode = 0o755
			}
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			n, cerr := io.Copy(f, io.LimitReader(tr, h.Size))
			if err := f.Close(); cerr == nil {
				cerr = err
			}
			if cerr != nil {
				return cerr
			}
			if n != h.Size {
				return errors.New("an archive entry is shorter than its header says")
			}
		}
	}
}

// cleanFetchedName makes an archive name a clean relative path, or says it is not.
func cleanFetchedName(n string) (string, bool) {
	n = strings.TrimPrefix(n, "./")
	if n == "" || n == "." {
		return ".", true
	}
	if len(n) > boxFetchNameMax || strings.HasPrefix(n, "/") || strings.ContainsAny(n, "\\\x00") {
		return "", false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	c := path.Clean(n)
	if c != strings.TrimSuffix(n, "/") || c == ".." || strings.HasPrefix(c, "../") || c == ".git" || strings.HasPrefix(c, ".git/") {
		return "", false
	}
	return c, true
}
