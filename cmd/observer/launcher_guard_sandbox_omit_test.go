//go:build sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals

package main

// launcherSandboxedLaunch reports what main does with args before cobra in
// a build without the sandbox module (terminal_sandbox_cli_omit.go): a
// sandboxed launch is refused, so it runs nothing.
func launcherSandboxedLaunch(args []string) (handled, runs bool) {
	_, ok := sandboxCLIDispatch(args)
	return ok, false
}
