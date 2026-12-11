//go:build sbo_omit_isolation

package main

// isSandboxPlaceholder is always false: this build has no sandbox, so nothing
// writes the placeholder.
func isSandboxPlaceholder([]byte, string) bool { return false }
