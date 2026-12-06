//go:build freebsd

package docextractproc

import "golang.org/x/sys/unix"

// rlimit is a soft and hard limit of v (FreeBSD's fields are int64).
func rlimit(v int64) unix.Rlimit { return unix.Rlimit{Cur: v, Max: v} }
