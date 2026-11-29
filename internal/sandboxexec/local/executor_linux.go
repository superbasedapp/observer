//go:build linux

package local

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// keyBytes is the size of the per-execution key (hex encoded on the wire).
const keyBytes = 32

// New builds the Linux executor. opts.Runner is required.
func New(opts Options) (*Executor, error) {
	if opts.Runner == nil {
		return nil, errors.New("local.New: no runner")
	}
	if opts.WorkDir != "" && !filepath.IsAbs(opts.WorkDir) {
		return nil, fmt.Errorf("local.New: the work directory %q is not absolute", opts.WorkDir)
	}
	return newExecutor(opts), nil
}

// Run runs one job: a fresh private directory, the code and the shim in its
// project directory, the tool socket in its output directory, then the
// interpreter through a runner wrapped by the job's own isolation provider
// (isolation required). The directory, the socket and the key are gone when
// Run returns. An error means the execution could not be set up at all; a
// run that was refused, failed or stopped is a Result.
func (e *Executor) Run(ctx context.Context, job sandboxexec.Job, tools sandboxexec.Tools) (sandboxexec.Result, error) {
	rt, ok := runtimeFor(job.Runtime)
	if !ok {
		return sandboxexec.Result{}, fmt.Errorf("local.Run: no runtime row %q", job.Runtime)
	}
	interp, err := resolveInterpreter(e.runtimes[job.Runtime])
	if err != nil {
		return sandboxexec.Result{}, fmt.Errorf("local.Run: the %s interpreter: %w", rt.name, err)
	}
	root, err := e.makeRunDir()
	if err != nil {
		return sandboxexec.Result{}, err
	}
	defer func() { _ = os.RemoveAll(root) }()
	project, output, cache := filepath.Join(root, dirProject), filepath.Join(root, dirOutput), filepath.Join(root, dirCache)
	entry, code := filepath.Join(project, rt.entry), filepath.Join(project, rt.code)
	if err := writeFiles(map[string][]byte{entry: rt.shim, code: job.Code}); err != nil {
		return sandboxexec.Result{}, err
	}
	key, err := newKey()
	if err != nil {
		return sandboxexec.Result{}, err
	}
	ch, err := openChannel(ctx, output, key, tools, job.MaxToolCalls)
	if err != nil {
		return sandboxexec.Result{}, err
	}
	defer ch.close()

	if e.isolation == nil {
		return refusedResult("no isolation is available on this host, and a code execution never runs without it"), nil
	}
	prov, err := e.isolation(extrun.OneShotDirs{Project: project, Output: output, Cache: cache, ProgramDirs: rt.programDirs(interp)})
	if err != nil {
		return refusedResult("the isolation profile could not be prepared: " + err.Error()), nil
	}
	req := extrun.Request{
		Component: Component,
		Program:   extrun.Program{Path: interp},
		Args:      rt.args(entry, code),
		Env:       extrun.EnvSpec{Set: []string{EnvSocket + "=" + ch.path, EnvKey + "=" + key}},
		Dir:       project,
		Limits:    mapLimits(job.Granted),
		// A code execution never runs without the isolation profile.
		RequireIsolation: true,
		CacheDir:         cache,
	}
	res := e.runnerWith(prov).Run(ctx, req)
	ch.close()
	return resultFrom(res, ch.callCount()), nil
}

// runnerWith returns a runner of its own for one execution: the base
// runner's seams with the execution's isolation provider.
func (e *Executor) runnerWith(p extrun.IsolationProvider) *extrun.Runner {
	b := e.base
	return &extrun.Runner{GOOS: b.GOOS, Resolve: b.Resolve, Inspect: b.Inspect, Hash: b.Hash, Getenv: b.Getenv, Exec: b.Exec, Isolation: p}
}

// makeRunDir creates the execution's private directory (0700) with its
// project, output and cache directories (0700 each).
func (e *Executor) makeRunDir() (string, error) {
	root, err := os.MkdirTemp(e.workDir, "sbo-exec-")
	if err != nil {
		return "", fmt.Errorf("local.Run: the run directory: %w", err)
	}
	for _, d := range []string{dirProject, dirOutput, dirCache} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			_ = os.RemoveAll(root)
			return "", fmt.Errorf("local.Run: the run directory: %w", err)
		}
	}
	return root, nil
}

// writeFiles writes each file owner-only.
func writeFiles(files map[string][]byte) error {
	for p, b := range files {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return fmt.Errorf("local.Run: %w", err)
		}
	}
	return nil
}

// newKey returns a fresh per-execution key, hex encoded.
func newKey() (string, error) {
	b := make([]byte, keyBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("local.Run: the channel key: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// resolveInterpreter checks that the configured interpreter is an absolute
// path and returns it with every symlink resolved (the runner refuses a
// symlinked program, and the final target is what runs and is hashed).
func resolveInterpreter(p string) (string, error) {
	if p == "" {
		return "", errors.New("not configured")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q is not an absolute path", p)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("%q cannot be resolved: %w", p, err)
	}
	return real, nil
}

// refusedResult is a run that was refused before the runner started
// anything: nothing was measured.
func refusedResult(detail string) sandboxexec.Result {
	return sandboxexec.Result{Outcome: sandboxexec.OutcomeRefused, Detail: detail, Used: map[string]int64{}}
}
