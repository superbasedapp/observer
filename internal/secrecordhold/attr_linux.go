//go:build linux

package secrecordhold

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ErrUnavailable is never returned on Linux; it exists so callers compile on
// every system.
var ErrUnavailable error

// Available reports whether this build can record. On Linux the answer is yes;
// whether this machine lets the holder make its namespaces is checked by the
// holder's own probe at launch.
func Available() error { return nil }

// Attr is the process attributes the host helper starts the holder with: a
// new user namespace that maps the caller's own user and group to themselves
// (no setuid helper, no root), a new network namespace, the two capabilities
// the setup needs (bringing the loopback up, opening a packet socket) as
// ambient ones, and a kill signal if the parent dies.
func Attr() *syscall.SysProcAttr {
	uid, gid := os.Getuid(), os.Getgid()
	return &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_NET_ADMIN, unix.CAP_NET_RAW},
		Pdeathsig:   syscall.SIGKILL,
	}
}

// DropCaps gives up every capability the holder has (and clears the ambient
// set), so the box it starts next holds none: bwrap refuses to run with
// capabilities it was not given by a setuid install. The packet socket stays
// open; reading it needs no capability.
func DropCaps() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	return unix.Capset(&hdr, &data[0])
}
