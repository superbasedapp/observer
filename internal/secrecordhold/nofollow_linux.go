//go:build linux

package secrecordhold

import "syscall"

// syscallNoFollow makes opening the recording refuse a symbolic link.
const syscallNoFollow = syscall.O_NOFOLLOW
