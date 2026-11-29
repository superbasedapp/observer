//go:build freebsd

package host

import "golang.org/x/sys/unix"

// rlimitOf is a soft and hard limit of v: unix.Rlimit's fields are int64 on
// FreeBSD (W3 merge, tracker W3M-19).
func rlimitOf(v int64) unix.Rlimit { return unix.Rlimit{Cur: v, Max: v} }
