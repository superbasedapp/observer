//go:build !sbo_omit_terminals && sbo_omit_terminals_sandbox

package main

// launch_cli_sandbox_omit.go is the omit twin of launch_cli_sandbox.go: a
// build without the sandbox module (component terminals.sandbox) has no
// sandbox backends, so no run is on a hosted box and a session wait is never
// refused for that reason. The daemon refuses the sandboxed launch itself.

// sessionWaitUnlinked is always false without the sandbox module.
func sessionWaitUnlinked(string) bool { return false }
