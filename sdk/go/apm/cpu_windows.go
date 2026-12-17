//go:build windows

package apm

import "syscall"

// cpuSeconds is this process's user and system CPU time.
func cpuSeconds() (user, system float64, ok bool) {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, 0, false
	}
	var created, exited, kernel, usr syscall.Filetime
	if err := syscall.GetProcessTimes(h, &created, &exited, &kernel, &usr); err != nil {
		return 0, 0, false
	}
	return ft(usr), ft(kernel), true
}

// ft is a FILETIME duration (100 ns units) in seconds.
func ft(f syscall.Filetime) float64 {
	return float64(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) / 1e7
}
