//go:build linux

package docextractproc

import (
	"os/exec"
	"syscall"
	"time"
)

// windowsHost: this is not Windows.
const windowsHost = false

// selfExe is this process's own image: /proc/self/exe stays the running
// binary even when its path has been replaced by an update.
func selfExe() (string, error) { return "/proc/self/exe", nil }

// prepare kills the child when the parent dies (a parent killed mid-read
// leaves no child behind) and puts it in its own process group.
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
}

// contain is a no-op: the child sets its own limits before it reads.
func contain(*exec.Cmd, time.Duration) (childJob, error) { return noJob{}, nil }
