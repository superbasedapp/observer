//go:build linux

package docextractproc

import (
	"time"

	"golang.org/x/sys/unix"
)

// setMemoryLimit sets RLIMIT_DATA (Linux counts the Go heap's private
// writable mappings against it): an allocation past it fails, and the Go
// runtime exits (out of memory).
func setMemoryLimit(n int64) error {
	return unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: uint64(n), Max: uint64(n)})
}

// setCPULimit sets RLIMIT_CPU to the CPU time used so far plus d, rounded
// up to whole seconds (cpuLimitSeconds). Soft and hard are equal: the
// kernel sends SIGKILL at the hard bound (a Go program ignores the SIGXCPU
// of a soft one).
func setCPULimit(d time.Duration) error {
	s := cpuLimitSeconds(cpuUsed(), d)
	return unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: s, Max: s})
}

// setFileLimits sets RLIMIT_NOFILE to files, RLIMIT_FSIZE to 0 (a write
// to a regular file fails; stdout is a pipe, which the bound does not
// count) and RLIMIT_CORE to 0, soft and hard equal.
func setFileLimits(files uint64) error {
	for _, l := range []struct {
		res int
		v   uint64
	}{{unix.RLIMIT_NOFILE, files}, {unix.RLIMIT_FSIZE, 0}, {unix.RLIMIT_CORE, 0}} {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.v, Max: l.v}); err != nil {
			return err
		}
	}
	return nil
}
