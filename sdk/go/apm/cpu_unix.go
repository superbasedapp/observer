//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package apm

import "syscall"

// cpuSeconds is this process's user and system CPU time.
func cpuSeconds() (user, system float64, ok bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0, false
	}
	return tv(ru.Utime), tv(ru.Stime), true
}

func tv(t syscall.Timeval) float64 {
	return float64(t.Sec) + float64(t.Usec)/1e6
}
