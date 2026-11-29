package local

import (
	"errors"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// ErrLinuxOnly is what Run answers on every OS but Linux.
var ErrLinuxOnly = errors.New("the local code executor runs on Linux only")

// Options builds an Executor.
type Options struct {
	// Runner is the base runner (the cmd layer passes
	// internal/extrun/host.NewRunner's). Its Isolation is not used: each
	// execution runs on a runner of its own whose Isolation is the
	// provider Isolation builds for that execution's directories.
	Runner *extrun.Runner
	// Isolation builds the one-shot isolation provider for one execution's
	// directories (the cmd layer passes isolation.Factory over this host's
	// facts). nil means no isolation is available here, and every
	// execution is refused (the runner requires isolation).
	Isolation extrun.IsolationFactory
	// Runtimes maps a runtime row ("python") to the absolute interpreter
	// path (sandboxexec.Settings.Runtimes). The path is resolved through
	// symlinks on every run.
	Runtimes map[string]string
	// WorkDir is the parent of every execution's private directory; "" is
	// the system temporary directory. Keep it short: the tool socket's path
	// must fit a unix socket address.
	WorkDir string
}

// Executor is the local one-shot sandboxexec.Executor. It is safe for
// concurrent use; each execution has its own directory, socket, key and
// runner.
type Executor struct {
	base      *extrun.Runner
	isolation extrun.IsolationFactory
	runtimes  map[string]string
	workDir   string
}

var _ sandboxexec.Executor = (*Executor)(nil)

// newExecutor copies opts into an Executor.
func newExecutor(opts Options) *Executor {
	rt := map[string]string{}
	for k, v := range opts.Runtimes {
		rt[k] = v
	}
	return &Executor{base: opts.Runner, isolation: opts.Isolation, runtimes: rt, workDir: opts.WorkDir}
}
