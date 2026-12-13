//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_upload.go plans and performs the copy of the developer's own
// project into the box. The plan is the terminals' own upload planner
// (hostedPlanUpload over sandboxremote.PlanManifest: the home and root rules, the
// project's own ignore rules, the credential-shaped, link and size exclusions and
// the scope caps), so nothing here decides what leaves the machine by itself. What
// this file adds is the folder inside a project (the plan with the paths cut to it)
// and the reads that open a file only when it is a regular file reached through no
// link.
//
// Ported from the fork's security_assess_box_wire.go (boxSubRoot, boxPlanManifestSub,
// boxPlanManifest) and security_assess_box_run.go (uploadTree). Fixes:
//   - the fork forced the non-repository listing on (NonGit: true), so a folder that
//     is not a git repository was uploaded although [terminal.sandbox.hosted]
//     upload_non_git was off; here the setting is honoured (the plan refuses the
//     folder and says which setting allows it);
//   - the fork planned a folder of a repository as a project of its own when git
//     could not list the repository, which drops the parent's ignore rules; here a
//     listing that fails refuses the plan;
//   - the fork opened upload files through hostedOpenNoFollow (linux only); the open
//     here builds on every platform, checks the path leads to a regular file by no
//     link and that the file opened is the file checked.

// errBoxSubdirNotFolder is a folder the request names that is not a folder inside
// the project.
var errBoxSubdirNotFolder = errors.New("terminal_sandbox: that is not a folder inside the project: it must exist and stay under the project's root")

// boxSubRoot resolves a folder inside a project to its real path. It must be an
// existing directory whose real path (links followed) stays under the project's
// real root; an empty sub is the project's own real root.
func boxSubRoot(root, sub string) (string, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", errBoxSubdirNotFolder
	}
	if sub == "" {
		return realRoot, nil
	}
	clean, ok := secassess.BoxCleanSubdir(sub)
	if !ok || clean == "" {
		return "", errBoxSubdirNotFolder
	}
	abs, err := filepath.EvalSymlinks(filepath.Join(realRoot, filepath.FromSlash(clean)))
	if err != nil {
		return "", errBoxSubdirNotFolder
	}
	if rel, err := filepath.Rel(realRoot, abs); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errBoxSubdirNotFolder
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return "", errBoxSubdirNotFolder
	}
	return abs, nil
}

// boxHome is the user's home as the upload rules read it (links resolved, forward
// slashes).
func boxHome() string {
	home, _ := os.UserHomeDir()
	if h, err := filepath.EvalSymlinks(home); err == nil {
		home = h
	}
	return filepath.ToSlash(home)
}

// boxPlanManifest plans the upload of a project's folder the way a hosted run does
// (a git repository's own listing, a plain folder's listing when the settings allow
// one), the home and root rules and the credential-shaped, link and size exclusions
// included.
func boxPlanManifest(ctx context.Context, root string, cfg config.Config) (sandboxremote.Manifest, error) {
	return hostedPlanUpload(ctx, root, boxHome(), hostedUploadListingFor(cfg.Terminal.Sandbox.Hosted))
}

// boxPlanManifestSub plans the upload of a folder inside a project (sub), as if that
// folder were the project's root: the project's own file listing (a git
// repository's tracked and untracked-not-ignored files) cut to that folder, with the
// paths relative to it and the same exclusions. With sub empty it is the whole
// project. It returns the manifest and the real folder its paths are relative to.
// The scope key names the folder, so a confirmation of the whole project does not
// cover a folder and the other way round.
func boxPlanManifestSub(ctx context.Context, root, sub string, cfg config.Config) (sandboxremote.Manifest, string, error) {
	real, err := boxSubRoot(root, sub)
	if err != nil {
		return sandboxremote.Manifest{}, "", err
	}
	if sub == "" {
		m, err := boxPlanManifest(ctx, real, cfg)
		return m, real, err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return sandboxremote.Manifest{}, "", errBoxSubdirNotFolder
	}
	cands, repo, lerr := hostedListWorkspace(ctx, realRoot)
	if lerr != nil {
		// A listing that failed is not retried as a plain folder: the project's own
		// ignore rules would be dropped.
		return sandboxremote.Manifest{}, "", lerr
	}
	if !repo {
		// Not a git working tree at its top: the folder is planned as a project of
		// its own.
		m, err := boxPlanManifest(ctx, real, cfg)
		return m, real, err
	}
	prefix := strings.TrimSuffix(filepath.ToSlash(strings.TrimPrefix(real, realRoot)), "/")
	prefix = strings.TrimPrefix(prefix, "/") + "/"
	var inside []sandboxremote.Candidate
	for _, c := range cands {
		if rest, ok := strings.CutPrefix(c.Path, prefix); ok && rest != "" {
			c.Path = rest
			inside = append(inside, c)
		}
	}
	m, err := sandboxremote.PlanManifest(sandboxremote.ManifestInput{Root: filepath.ToSlash(real), Home: boxHome(), Repository: true, Candidates: inside})
	if err != nil {
		return m, real, fmt.Errorf("terminal_sandbox: %w", err)
	}
	return m, real, nil
}

// boxManifestRefusal is a sentence for an upload the rules refused.
func boxManifestRefusal(err error) string {
	msg := strings.TrimPrefix(err.Error(), "terminal_sandbox: ")
	if !secassess.BoxPlainLine(msg, 300) {
		msg = secassess.CleanText(msg, 300)
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return "The upload rules refused this folder: " + msg
}

// boxSafeRel says rel is a plain relative path with no ".." step, so the path it is
// joined under a box directory stays under it.
func boxSafeRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return false
	}
	for _, p := range strings.Split(rel, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

// boxOpenRegular opens rel under realRoot for reading only when it leads to a
// regular file by no link (a link in the file's own name or in a folder above it
// refuses) and the file opened is the file checked, so a swap between the check and
// the open is refused. It is the portable form of an O_NOFOLLOW open.
func boxOpenRegular(realRoot, rel string) (*os.File, error) {
	if !boxSafeRel(rel) {
		return nil, fmt.Errorf("%q is not a path inside the project", rel)
	}
	abs := filepath.Join(realRoot, filepath.FromSlash(rel))
	li, err := os.Lstat(abs) //nolint:gosec // G703: abs is under the project's real root and rel passed boxSafeRel; Lstat follows no link
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil || real != abs {
		return nil, fmt.Errorf("%s is reached through a link", rel)
	}
	f, err := os.Open(abs) //nolint:gosec // G304: a path the upload plan listed under the project's real root, checked above
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("%s changed while it was being opened", rel)
	}
	return f, nil
}

// boxReadRegular reads at most limit bytes of rel (and one more, so the caller can
// tell a longer file), through boxOpenRegular.
func boxReadRegular(realRoot, rel string, limit int64) ([]byte, error) {
	f, err := boxOpenRegular(realRoot, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// boxUploadBatch is how many files go in one call (the client packs each call in
// tar parts of its own).
const boxUploadBatch = 1500

// boxCanaryFiles are the daemon's own per-run samples for the steps that read the
// box's files: made after the project's files and named by this run's random word,
// so the project cannot have predicted the names.
func boxCanaryFiles(steps []string, nonce string) []sandboxremote.UploadFile {
	var out []sandboxremote.UploadFile
	for _, step := range steps {
		spec, ok := secassess.BoxCanaryFor(secassess.BoxStep(step), nonce)
		if !ok {
			continue
		}
		content := spec.Content
		out = append(out, sandboxremote.UploadFile{
			Path: spec.File, Mode: 0o644, Size: int64(len(content)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content)), nil },
		})
	}
	return out
}

// uploadTree puts the project's files and the per-run samples in the box and checks
// the count there against what was sent. It returns how many files and bytes of the
// project went in.
func uploadTree(ctx context.Context, s *boxSession, m sandboxremote.Manifest, realRoot string, canaries []sandboxremote.UploadFile) (files int, bytesSent int64, err error) {
	if err := s.mkdirs(ctx, s.L.Src); err != nil {
		return 0, 0, err
	}
	var batch []sandboxremote.UploadFile
	sent := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		werr := s.Client.WriteFiles(ctx, s.ID, batch)
		batch = batch[:0]
		return werr
	}
	for _, f := range m.Files {
		if !boxSafeRel(f.Path) {
			return 0, 0, fmt.Errorf("the upload plan holds a path that is not inside the project")
		}
		rel := f.Path
		mode := uint32(0o644)
		if fi, lerr := os.Lstat(filepath.Join(realRoot, filepath.FromSlash(rel))); lerr == nil && fi.Mode().Perm()&0o111 != 0 {
			mode = 0o755
		}
		batch = append(batch, sandboxremote.UploadFile{
			Path: path.Join(s.L.Src, rel), Mode: mode, Size: f.Size,
			Open: func() (io.ReadCloser, error) { return boxOpenRegular(realRoot, rel) },
		})
		sent++
		bytesSent += f.Size
		if len(batch) >= boxUploadBatch {
			if err := flush(); err != nil {
				return 0, 0, err
			}
		}
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
	}
	nProject := sent
	for _, c := range canaries {
		c.Path = path.Join(s.L.Src, c.Path)
		batch = append(batch, c)
		sent++
	}
	if err := flush(); err != nil {
		return 0, 0, err
	}
	out, code, oerr := s.Ex.Output(ctx, []string{"/bin/sh", "-c", `find "$1" -type f | wc -l`, "sh", s.L.Src}, 64)
	if oerr != nil || code != 0 {
		return 0, 0, errors.New("the box could not count the files it received")
	}
	got, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	if got != sent {
		return 0, 0, fmt.Errorf("the box holds %d files, %d were sent", got, sent)
	}
	return nProject, bytesSent, nil
}
