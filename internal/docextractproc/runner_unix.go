//go:build unix

package docextractproc

import (
	"os"
	"syscall"
	"time"
)

// endEvidence is what a unix child's end tells about its CPU bound: a
// SIGKILL and the CPU time (user and system, what RLIMIT_CPU counts) it
// used against limit.
func endEvidence(ps *os.ProcessState, limit time.Duration) cpuEvidence {
	e := cpuEvidence{limitKills: -1, cpu: ps.UserTime() + ps.SystemTime(), limit: limit}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok {
		e.sigkill = ws.Signaled() && ws.Signal() == syscall.SIGKILL
		e.nonZero = ws.Exited() && ws.ExitStatus() != 0
	}
	return e
}
