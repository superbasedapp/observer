//go:build unix && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// notifyTerminalResize delivers SIGWINCH on c, so `observer sandbox shell` can send
// the new terminal size to the remote shell.
func notifyTerminalResize(c chan<- os.Signal) { signal.Notify(c, syscall.SIGWINCH) }

// sandholdShellSignals end `observer sandbox shell`'s session: an interrupt
// that reaches this process, SIGTERM, and SIGHUP (its terminal closed).
func sandholdShellSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}
