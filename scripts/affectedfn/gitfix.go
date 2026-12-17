package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// gitfix.go reads a fix commit's changed files with git, as data. The
// repository is a bare one in the work directory: nothing is checked out,
// no hook, filter or helper from the repository runs, only https is
// allowed, and the system and user git configuration are not read. Blobs
// are read one at a time, after their size is checked.

// changedFile is one source file a fix touched: its content before and
// after (empty when added or removed).
type changedFile struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Caps on a fix commit.
const (
	maxCommitFiles     = 300
	maxSourceFiles     = 60
	maxGitBlobBytes    = 2 << 20
	gitCommandDeadline = 4 * time.Minute
)

// gitEnv is the environment every git command runs with.
func gitEnv(home string) []string {
	return []string{
		"HOME=" + home,
		"PATH=" + os.Getenv("PATH"),
		// The proxy and its certificate bundle, when the host has one.
		"HTTPS_PROXY=" + os.Getenv("HTTPS_PROXY"), "https_proxy=" + os.Getenv("https_proxy"),
		"NO_PROXY=" + os.Getenv("NO_PROXY"),
		"GIT_SSL_CAINFO=" + os.Getenv("GIT_SSL_CAINFO"),
		"SSL_CERT_FILE=" + os.Getenv("SSL_CERT_FILE"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GIT_LFS_SKIP_SMUDGE=1",
		"GIT_ALLOW_PROTOCOL=https",
	}
}

// gitArgs are prepended to every git command.
var gitArgs = []string{
	"-c", "core.hooksPath=" + os.DevNull,
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "core.fsmonitor=false",
	"-c", "credential.helper=",
	"-c", "transfer.fsckObjects=true",
}

// git runs one git command in the bare repository dir.
func git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gitCommandDeadline)
	defer cancel()
	full := append(append([]string{}, gitArgs...), args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // fixed binary; arguments are validated shas, paths from git's own output, and a checked https URL
	cmd.Dir = dir
	cmd.Env = gitEnv(dir)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

// fetchFixCommit fetches c into a bare repository under work and returns
// the source files it changed (keep decides which), every path it changed
// and notes.
func fetchFixCommit(ctx context.Context, work string, c fixCommit, keep func(string) bool) (files []changedFile, paths, notes []string, err error) {
	if len(c.SHA) != 40 {
		return nil, nil, nil, fmt.Errorf("affectedfn: commit %s is abbreviated; git fetches a full id only", c.SHA)
	}
	dir := filepath.Join(work, "git", strings.NewReplacer("https://github.com/", "", "/", "__").Replace(c.Repo))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("affectedfn: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if _, err := git(ctx, dir, "init", "--bare", "--quiet"); err != nil {
			return nil, nil, nil, err
		}
		// A named remote: blobs a partial fetch leaves out are fetched
		// later only from a configured promisor remote.
		if _, err := git(ctx, dir, "remote", "add", "origin", c.Repo+".git"); err != nil {
			return nil, nil, nil, err
		}
	}
	// Two levels of history, no blobs: the blobs read below are fetched one
	// by one from the promisor remote.
	if _, err := git(ctx, dir, "fetch", "--quiet", "--no-tags", "--depth=2", "--filter=blob:none", "origin", c.SHA); err != nil {
		return nil, nil, nil, err
	}
	parent := c.SHA + "^1"
	out, err := git(ctx, dir, "diff", "--name-status", "--no-renames", "-z", parent, c.SHA)
	if err != nil {
		return nil, nil, nil, err
	}
	fields := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	kept := 0
	for i := 0; i+1 < len(fields); i += 2 {
		status, p := fields[i], fields[i+1]
		if len(paths) >= maxCommitFiles {
			notes = append(notes, fmt.Sprintf("commit %s changes more than %d files; the rest were not read", c.SHA[:12], maxCommitFiles))
			break
		}
		paths = append(paths, p)
		if !keep(p) {
			continue
		}
		kept++
		if kept > maxSourceFiles {
			notes = append(notes, fmt.Sprintf("commit %s changes more than %d source files; the rest were not read", c.SHA[:12], maxSourceFiles))
			break
		}
		f := changedFile{Path: p}
		if status != "A" {
			if f.Before, err = gitBlob(ctx, dir, parent, p); err != nil {
				notes = append(notes, err.Error())
				continue
			}
		}
		if status != "D" {
			if f.After, err = gitBlob(ctx, dir, c.SHA, p); err != nil {
				notes = append(notes, err.Error())
				continue
			}
		}
		files = append(files, f)
	}
	return files, paths, notes, nil
}

// gitBlob reads rev:path after checking its size.
func gitBlob(ctx context.Context, dir, rev, p string) (string, error) {
	obj := rev + ":" + p
	sz, err := git(ctx, dir, "cat-file", "-s", obj)
	if err != nil {
		return "", err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(sz)), 10, 64)
	if err != nil || n > maxGitBlobBytes {
		return "", fmt.Errorf("%s is over %d bytes; not read", p, maxGitBlobBytes)
	}
	out, err := git(ctx, dir, "cat-file", "blob", obj)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
