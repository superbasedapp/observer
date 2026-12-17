package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/marmutapp/superbased-observer/internal/diag"
)

// listenInUseFlags names, per daemon listener, how to move it elsewhere.
var listenInUseFlags = map[string]string{
	"proxy":     "another port with --port",
	"dashboard": "another address with --dashboard-addr",
}

// listenInUseStop names, per OS, how to stop the daemon that holds the
// port: `observer service stop` where Observer runs as a service; native
// Windows has no service, so the daemon stops where it was started (lead
// review of L-495).
var listenInUseStop = map[string]string{
	"windows": "press Ctrl+C in the window it runs in, or, if VS Code started it, run SuperBased: Stop Daemon there",
}

// listenInUseStopDefault is how to stop it everywhere else.
const listenInUseStopDefault = "`observer service stop`"

// listenInUseGOOS is the OS the message is for (a var so tests pick one).
var listenInUseGOOS = runtime.GOOS

// listenInUseError turns a failed bind of one of the daemon's own listeners
// (proxy, dashboard) into a message that says what is most likely going on
// and what to do (L-495). A port in use is most often another Observer
// daemon on this machine: the message names its pid when a live lock beside
// the database says so, then the ways out (restart that daemon with
// `observer restart`, stop it, or give this one another address). Any other
// error is returned as it was. The caller adds the listener's name in front.
func listenInUseError(name, addr string, err error, others func() []int) error {
	if err == nil || !isAddrInUse(err) {
		return err
	}
	who := "another program"
	if others != nil {
		if pids := others(); len(pids) > 0 {
			ids := make([]string, len(pids))
			for i, p := range pids {
				ids[i] = fmt.Sprint(p)
			}
			who = "another Observer daemon (pid " + strings.Join(ids, ", ") + ")"
		}
	}
	stop, ok := listenInUseStop[listenInUseGOOS]
	if !ok {
		stop = listenInUseStopDefault
	}
	return fmt.Errorf("%s is already in use, most likely by %s. "+
		"To restart the daemon that is running, run `observer restart`; to stop it, %s; "+
		"to run this one beside it, give its %s %s: %w",
		addr, who, stop, name, listenInUseFlags[name], err)
}

// isAddrInUse reports a bind refused because the address is taken: EADDRINUSE,
// or Windows' own code for it (WSAEADDRINUSE, which syscall.EADDRINUSE does
// not match there).
func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, wsaAddrInUse)
}

// wsaAddrInUse is WSAEADDRINUSE (10048), the code a Windows bind returns for
// a taken address. Matching it on another OS is harmless: no bind returns it.
const wsaAddrInUse = syscall.Errno(10048)

// otherDaemonPIDs lists the pids of the other live Observer daemons whose
// lock sits in dbDir, this process left out. Best-effort: an unreadable
// lock directory lists none.
func otherDaemonPIDs(dbDir string) func() []int {
	return func() []int {
		locks, err := diag.LiveLocks(dbDir)
		if err != nil {
			return nil
		}
		self := os.Getpid()
		var pids []int
		for _, l := range locks {
			if l.PID != self {
				pids = append(pids, l.PID)
			}
		}
		return pids
	}
}
