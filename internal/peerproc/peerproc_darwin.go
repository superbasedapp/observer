//go:build darwin

package peerproc

import (
	"context"
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"

	"github.com/marmutapp/superbased-observer/internal/callerid"
	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

// macOS offers no caller lookup: no Seatbelt profile reaches the host's
// loopback (it refuses the host tier) and the Apple container row has its
// own network, so no box can be a loopback caller (package doc).
const supported = false

func find(context.Context, netip.AddrPort, netip.AddrPort, map[int]string) (Peer, error) {
	return Peer{SocketUID: -1}, ErrUnsupported
}

// sZomb is SZOMB in <sys/proc.h>: the process has exited and waits for its
// parent to reap it.
const sZomb = 5

// startToken is the process's start time from sysctl kern.proc.pid, so a
// sandboxed CLI launch's marker is not kept alive by a later process that
// reused its pid (callerid fixes-1, L2). A zombie keeps its start time
// until it is reaped, but has exited, so it has no token.
func startToken(pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil || int(kp.Proc.P_pid) != pid || kp.Proc.P_stat == sZomb {
		return "", false
	}
	t := kp.Proc.P_starttime
	if t.Sec == 0 && t.Usec == 0 {
		return "", false
	}
	return fmt.Sprintf("%d.%06d", t.Sec, t.Usec), true
}

// ancestors walks pid's parents through sysctl kern.proc.pid. A parent that
// started after its child is a reused pid and ends the walk.
func ancestors(pid int) []int {
	return callerid.Ancestors(pid, func(child int) (int, bool) {
		kc, err := unix.SysctlKinfoProc("kern.proc.pid", child)
		if err != nil || kc == nil || int(kc.Proc.P_pid) != child {
			return 0, false
		}
		parent := int(kc.Eproc.Ppid)
		if parent <= 0 {
			return 0, false
		}
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", parent)
		if err != nil || kp == nil || int(kp.Proc.P_pid) != parent {
			return 0, false
		}
		ct, pt := kc.Proc.P_starttime, kp.Proc.P_starttime
		if pt.Sec > ct.Sec || (pt.Sec == ct.Sec && pt.Usec > ct.Usec) {
			return 0, false
		}
		return parent, true
	})
}

// envMarker reads no other process's environment on this platform.
func envMarker([]int, []string) (string, bool) { return "", false }

// pcbListSysctl is the TCP connection table netstat reads (every account's
// connections, readable without privilege).
const pcbListSysctl = "net.inet.tcp.pcblist_n"

// readPCBList is the sysctl read (a var so a test can feed a fixture).
var readPCBList = func() ([]byte, error) { return unix.SysctlRaw(pcbListSysctl) }

// owner reads the connection's client end from the kernel's TCP table. The
// records are xnu's private layout (callerid.ParsePCBListN), so the answer
// is trusted only when the daemon's own accepted socket reads as its own
// uid in the same table: a layout this build misreads fails that check
// and answers unreadable (which dashauth admits on macOS, rule U3), never
// a wrong owner.
func owner(client, server netip.AddrPort) dashauth.Peer {
	data, err := readPCBList()
	if err != nil {
		return dashauth.Peer{Cause: dashauth.CauseUnreadable, Detail: "the kernel's TCP table (" + pcbListSysctl + ") could not be read: " + err.Error()}
	}
	rows, err := callerid.ParsePCBListN(data)
	if err != nil {
		return dashauth.Peer{Cause: dashauth.CauseUnreadable, Detail: "the kernel's TCP table (" + pcbListSysctl + ") did not parse"}
	}
	self := selfAccount()
	if srv, ok := callerid.FindServerEnd(rows, client, server); !ok || srv.UID != self.UID {
		return dashauth.Peer{Cause: dashauth.CauseUnreadable, Detail: "the kernel's TCP table failed its self-check (the daemon's own end of the connection did not read as its own account)"}
	}
	row, end := callerid.FindClientEnd(rows, client, server)
	return peerFromEnd(row, end, self)
}

// selfAccount is this process's effective uid, the uid xnu stamps on the
// sockets it opens (kauth_cred_getuid).
func selfAccount() dashauth.Account { return dashauth.UIDAccount(os.Geteuid()) }
