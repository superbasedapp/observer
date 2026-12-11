//go:build !unix && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"os"
	"syscall"
)

// notifyTerminalResize is a no-op where there is no resize signal (Windows):
// the session keeps the size it was opened with.
func notifyTerminalResize(chan<- os.Signal) {}

// sandholdShellSignals end `observer sandbox shell`'s session where there is
// no SIGHUP: an interrupt that reaches this process, and SIGTERM.
func sandholdShellSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
