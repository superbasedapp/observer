//go:build sbo_omit_org_update

package main

// resetUpdateRuntimeMemo has nothing to forget: a build without org.update
// memoises no updateRuntime (update_omitted.go).
func resetUpdateRuntimeMemo() {}
