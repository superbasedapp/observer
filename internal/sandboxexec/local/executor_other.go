//go:build !linux

package local

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// New answers an executor whose Run returns ErrLinuxOnly: the one-shot
// isolation profile is bwrap, which runs on Linux only. The cmd layer
// passes no executor here, so code mode answers unavailable.
func New(opts Options) (*Executor, error) { return newExecutor(opts), nil }

// Run returns ErrLinuxOnly.
func (e *Executor) Run(context.Context, sandboxexec.Job, sandboxexec.Tools) (sandboxexec.Result, error) {
	return sandboxexec.Result{}, ErrLinuxOnly
}
