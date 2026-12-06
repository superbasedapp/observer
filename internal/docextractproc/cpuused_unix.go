//go:build unix

package docextractproc

import (
	"time"

	"golang.org/x/sys/unix"
)

// cpuUsed is the CPU time (user and system) this process has used so far;
// 0 when the OS does not say.
func cpuUsed() time.Duration {
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
