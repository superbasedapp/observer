//go:build !sbo_omit_org_update

package main

import "sync"

// resetUpdateRuntimeMemo forgets the process's memoised updateRuntime. A real
// daemon is its own process and builds it once; a test binary runs every
// in-process `observer start` in one process, and since headless phase 0
// a --no-dashboard daemon builds it too (daemon_upkeep.go), so a later test
// must not inherit a runtime bound to an earlier test's closed database.
func resetUpdateRuntimeMemo() {
	updateRuntimeOnce = sync.Once{}
	updateRuntimeInst = nil
}
