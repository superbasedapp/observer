//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import "github.com/marmutapp/superbased-observer/internal/sandboxrelayd"

// sandbox_deadrun_hold.go composes the one dead-run hold every prune of a
// dead helper's relay record asks first (sandboxrelayd.SetDeadRunHold):
// each piece that can keep a run whose helper is gone (the local container
// re-adoption, a hosted box kept for re-attach) adds its own rule, and a
// run any rule holds keeps its record and lock file.

// sandboxDeadRunHolds are the pieces' rules, each appended from its init.
var sandboxDeadRunHolds []func(observerDir, runID string) bool

func init() { sandboxrelayd.SetDeadRunHold(sandboxDeadRunHeld) }

// sandboxDeadRunHeld reports whether any piece holds runID.
func sandboxDeadRunHeld(observerDir, runID string) bool {
	for _, held := range sandboxDeadRunHolds {
		if held(observerDir, runID) {
			return true
		}
	}
	return false
}
