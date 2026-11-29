//go:build unix && !freebsd

package host

import "golang.org/x/sys/unix"

// rlimitOf is a soft and hard limit of v. unix.Rlimit's fields are uint64 on
// every unix but FreeBSD (rlimit_freebsd.go; W3 merge, tracker W3M-19).
func rlimitOf(v int64) unix.Rlimit { return unix.Rlimit{Cur: uint64(v), Max: uint64(v)} }
