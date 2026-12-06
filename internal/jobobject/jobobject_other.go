//go:build !windows

package jobobject

import (
	"io"
	"os/exec"
	"time"
)

// AttachProcess is a no-op on non-Windows builds. The V7-1 zombie
// failure mode is Windows-specific (the codex.exe Stop-Process path
// at v1.7.5); POSIX uses signal forwarding which already cascades.
// Returns a no-op Closer so call sites can defer Close() uniformly.
func AttachProcess(_ *exec.Cmd) (io.Closer, error) {
	return noopCloser{}, nil
}

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// Limited is the job AttachLimited made; on non-Windows builds there is
// none.
type Limited struct{}

// Close is a no-op.
func (*Limited) Close() error { return nil }

// LimitTerminations is always zero: no job, no limit kill.
func (*Limited) LimitTerminations() (int, error) { return 0, nil }

// AttachLimited is a no-op on non-Windows builds (the caller sets its
// limits another way there).
func AttachLimited(_ *exec.Cmd, _ int64, _ time.Duration) (*Limited, error) {
	return &Limited{}, nil
}
