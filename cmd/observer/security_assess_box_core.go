//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/boxexec"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/filehash"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// security_assess_box_core.go is the box assessment's connection to one box: the
// layout of what the daemon puts in the box, the session over the executor, and
// the helpers every engine file shares. The engine file (Opengrep) has its own
// omit tag and runs through the runner of this session.
//
// Ported from the fork's security_assess_box_core.go (4ebfdddd32, 031ca23e38).
// Changes: the file hash is the shared internal/filehash, a read of a file the box
// wrote runs under the run's context (the fork read under a context of its own that
// a stop did not reach), and the box output reads are bounded by the callers.

// boxLayout is where things live in a box. Everything is under the box user's
// home (the one directory it can always write); nothing is placed at a path the
// project's own files could shadow.
type boxLayout struct {
	Home string
	// Root holds every Observer-made directory of the assessment.
	Root string
	// Src is the uploaded project tree; Bin the pinned programs; Pack the rule
	// pack; Cache and Out the engines' own home and output directories; DB the
	// vulnerability data the dependency step's program reads.
	Src, Bin, Pack, Cache, Out, DB string
}

// errBoxEngineUnpinned: the engine on this machine is not one a pin vouches for, so
// it is never put in a box.
var errBoxEngineUnpinned = errors.New("the engine on this machine is not one of the pinned builds, so it is not uploaded")

// errBoxNotInstalled: the engine, its rule pack or its data is not on this machine.
var errBoxNotInstalled = errors.New("the program or its data is not available on this machine")

// boxLayoutFor lays out under the box user's home.
func boxLayoutFor(home string) boxLayout {
	root := path.Join(home, ".observer-assess")
	return boxLayout{
		Home: home, Root: root, Src: path.Join(home, "assess-src"),
		Bin: path.Join(root, "bin"), Pack: path.Join(root, "pack"), Cache: path.Join(root, "cache"),
		Out: path.Join(root, "out"), DB: path.Join(root, "db"),
	}
}

// boxSession is one assessment's live box: the client, the layout and the runner
// every driver runs through.
type boxSession struct {
	ctx    context.Context
	Client sandboxremote.Client
	ID     string
	Ex     *boxexec.Executor
	RS     *boxexec.RunnerSet
	Runner *extrun.Runner
	L      boxLayout
	// Tools are the files the daemon has uploaded, by box path.
	Tools []boxexec.Tool
}

// randomWord is a fresh lowercase-hex word (the executor's run marker).
func randomWord() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// newBoxSession discovers the box user's home and builds the session. A box that
// does not say where its home is, or says something that is not a plain absolute
// path, is not used.
func newBoxSession(ctx context.Context, c sandboxremote.Client, id string) (*boxSession, error) {
	ex := &boxexec.Executor{Box: c, ID: id, Nonce: randomWord}
	out, code, err := ex.Output(ctx, []string{"/bin/sh", "-c", `printf %s "$HOME"`}, 512)
	home := strings.TrimSpace(string(out))
	if err != nil || code != 0 || !path.IsAbs(home) || path.Clean(home) != home || home == "/" {
		return nil, fmt.Errorf("the box did not say where its user's home is")
	}
	s := &boxSession{ctx: ctx, Client: c, ID: id, Ex: ex, L: boxLayoutFor(home)}
	s.rebuild()
	return s, nil
}

// rebuild (re)makes the runner over the tools uploaded so far.
func (s *boxSession) rebuild() {
	_, s.RS = boxexec.NewRunner(s.Ex, s.Tools, map[string]string{"git": "/usr/bin/git"})
	s.Runner = s.RS.Runner(nil)
}

// isolatedRunner is the runner a driver asks for when it wants the run wrapped:
// the box is the isolation, so the plan is unchanged and the run record names the
// box.
func (s *boxSession) isolatedRunner() func(extrun.IsolationProvider) *extrun.Runner {
	return func(p extrun.IsolationProvider) *extrun.Runner { return s.RS.Runner(p) }
}

// isolate is a driver's Isolate: always the box.
func (s *boxSession) isolate(extrun.OneShotDirs) (extrun.IsolationProvider, error) {
	return boxexec.Provider{}, nil
}

// mkdirs makes directories in the box.
func (s *boxSession) mkdirs(ctx context.Context, dirs ...string) error {
	argv := append([]string{"mkdir", "-p", "--"}, dirs...)
	out, code, err := s.Ex.Output(ctx, argv, 2048)
	if err != nil || code != 0 {
		return fmt.Errorf("the box could not make its working directories: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// readFile reads a file the box wrote, capped; it is the box's word, and the
// caller treats it that way.
func (s *boxSession) readFile(p string, limit int64) ([]byte, error) {
	return s.Client.ReadFile(s.ctx, s.ID, p, limit)
}

// uploadTool uploads one verified local file as a program of the box (mode 0755)
// and records it; digest is the sha256 the daemon verified it against, and the
// box's copy is hashed after the upload and must match.
func (s *boxSession) uploadTool(ctx context.Context, local, boxPath, digest string, mode uint32) error {
	fi, err := os.Stat(local)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path.Base(local))
	}
	t := boxexec.Tool{
		BoxPath: boxPath, Digest: digest, Size: fi.Size(), Mode: mode,
		Open: func() (io.ReadCloser, error) { return os.Open(local) }, //nolint:gosec // G304: a verified engine path the cmd layer chose
	}
	if err := s.mkdirs(ctx, path.Dir(boxPath)); err != nil {
		return err
	}
	if err := boxexec.Upload(ctx, s.Ex, []boxexec.Tool{t}); err != nil {
		return err
	}
	s.Tools = append(s.Tools, t)
	s.rebuild()
	return nil
}

// uploadBytes uploads in-memory files (the rule pack) under a box directory, each
// checked by digest.
func (s *boxSession) uploadBytes(ctx context.Context, dir string, files map[string][]byte) error {
	var ts []boxexec.Tool
	for name, b := range files {
		sum := sha256.Sum256(b)
		ts = append(ts, boxexec.Tool{
			BoxPath: path.Join(dir, name), Digest: hex.EncodeToString(sum[:]), Size: int64(len(b)), Mode: 0o644,
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(b))), nil },
		})
	}
	return boxexec.Upload(ctx, s.Ex, ts)
}

// fileSHA256Of hashes a local file.
func fileSHA256Of(p string) (string, error) { return filehash.SHA256(p) }

// boxHostIsBoxBuild says this machine's own scanner builds are the linux amd64 ones a
// box runs, so a guided install here makes a program a box can use. It lives here, with
// the box's core, because the Opengrep, Trivy and osv-scanner steps all read it and any
// one of them may be compiled out.
func boxHostIsBoxBuild() bool { return runtime.GOOS == "linux" && runtime.GOARCH == "amd64" }

// boxFindingOf turns a normalized finding of a driver into what the seam carries:
// a place, a rule and a level, and the closed reference ids; the finding's own text
// is the driver's template, never the box's.
func boxFindingOf(step, engine string, f secfinding.Finding) dashapi.BoxFinding {
	level := "warning"
	switch f.Severity {
	case policy.FindingSeverityCritical, policy.FindingSeverityHigh:
		level = "error"
	case policy.FindingSeverityLow, policy.FindingSeverityInfo:
		level = "note"
	}
	return dashapi.BoxFinding{
		Step: step, Engine: engine, RuleID: f.Rule.ID, Level: level, Message: f.Message,
		Path: f.Location.RelPath, Line: f.Location.StartLine, EndLine: f.Location.EndLine, CWE: append([]string(nil), f.References.CWE...),
	}
}
