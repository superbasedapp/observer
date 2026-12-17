//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

package apm

// cpuSeconds: not read on this platform (the series is left out).
func cpuSeconds() (user, system float64, ok bool) { return 0, 0, false }
