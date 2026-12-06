//go:build windows

package docextractproc

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/marmutapp/superbased-observer/internal/jobobject"
)

// windowsHost: this is Windows.
const windowsHost = true

// selfExe is the running binary's path.
func selfExe() (string, error) { return os.Executable() }

// prepare starts the child with no console window: under a daemon started
// with DETACHED_PROCESS (no console of its own), a console program would
// otherwise get a new console, and every file read would flash a window
// (cmd/observerw/run_windows.go sets the same).
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// contain assigns the started child to a job object with its memory,
// CPU-time and one-process limits and kill-on-close, before the parent
// writes a byte of the request (the child is blocked reading stdin until
// then). Not yet run live on Windows (FILES-PROC-1).
func contain(cmd *exec.Cmd, cpu time.Duration) (childJob, error) {
	l, err := jobobject.AttachLimited(cmd, ChildMemoryBytes, cpu)
	if err != nil {
		return nil, fmt.Errorf("docextractproc: child limits: %w", err)
	}
	return winJob{l}, nil
}

// winJob is the child's job object.
type winJob struct{ l *jobobject.Limited }

func (j winJob) release() { _ = j.l.Close() }

// limitKills is the job's count of processes ended for a limit (of its
// limits only the CPU time ends a process); -1 when it cannot be read.
func (j winJob) limitKills() int {
	n, err := j.l.LimitTerminations()
	if err != nil {
		return -1
	}
	return n
}

// endEvidence is what a Windows child's end tells about its CPU bound: a
// kill is an exit code, and the job's bound counts user-mode time.
func endEvidence(ps *os.ProcessState, limit time.Duration) cpuEvidence {
	return cpuEvidence{limitKills: -1, exitOnly: true, nonZero: ps.ExitCode() != 0, cpu: ps.UserTime(), limit: limit}
}
