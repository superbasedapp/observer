//go:build !unix

package main

import "errors"

// reexecSupported is false on a native-Windows daemon (no execve). There the
// daemon restarts itself by starting a second daemon and handing its ports
// over once that one serves (restart_respawn.go, L-495); execSelf is never
// reached.
func reexecSupported() bool { return false }

// execSelf is unsupported on this OS. main() only calls it when
// restartRequested is set, which only the in-place mechanism sets, and that
// mechanism is unix only (processSelfRestart): defence in depth.
func execSelf() error {
	return errors.New("in-process restart is not supported on this OS - run `observer restart`, which starts a second daemon and hands over to it")
}
