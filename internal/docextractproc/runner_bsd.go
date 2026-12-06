//go:build unix && !linux

package docextractproc

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// windowsHost: this is not Windows.
const windowsHost = false

// selfExe is the running binary's path.
func selfExe() (string, error) { return os.Executable() }

// prepare puts the child in its own process group.
func prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// contain is a no-op: the child sets its own limits before it reads.
func contain(*exec.Cmd, time.Duration) (childJob, error) { return noJob{}, nil }
