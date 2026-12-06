//go:build unix && !linux

package docextractproc

import (
	"time"

	"golang.org/x/sys/unix"
)

// setMemoryLimit sets RLIMIT_DATA. macOS accepts it and does not enforce
// it: there the child's memory is bounded by the in-process meter and the
// Go soft limit alone (docs/admission-setup.md). A refusal is not fatal
// (best effort on these systems).
func setMemoryLimit(n int64) error {
	v := rlimit(n)
	_ = unix.Setrlimit(unix.RLIMIT_DATA, &v)
	return nil
}

// setCPULimit sets RLIMIT_CPU to the CPU time used so far plus d, rounded
// up to whole seconds, soft and hard equal (SIGKILL at the bound).
func setCPULimit(d time.Duration) error {
	v := rlimit(int64(cpuLimitSeconds(cpuUsed(), d)))
	return unix.Setrlimit(unix.RLIMIT_CPU, &v)
}

// setFileLimits sets RLIMIT_NOFILE to files, RLIMIT_FSIZE to 0 and
// RLIMIT_CORE to 0, soft and hard equal.
func setFileLimits(files uint64) error {
	for _, l := range []struct {
		res int
		v   int64
	}{{unix.RLIMIT_NOFILE, int64(files)}, {unix.RLIMIT_FSIZE, 0}, {unix.RLIMIT_CORE, 0}} {
		v := rlimit(l.v)
		if err := unix.Setrlimit(l.res, &v); err != nil {
			return err
		}
	}
	return nil
}
