//go:build unix && !linux && !freebsd

package docextractproc

import "golang.org/x/sys/unix"

// rlimit is a soft and hard limit of v.
func rlimit(v int64) unix.Rlimit { return unix.Rlimit{Cur: uint64(v), Max: uint64(v)} }
