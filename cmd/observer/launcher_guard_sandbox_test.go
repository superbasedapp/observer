//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

// launcherSandboxedLaunch reports what main does with args before cobra
// (terminal_sandbox_cli.go parseSandboxCLI): handled when the line asks
// for a sandboxed launch, runs when the launch goes ahead (a refused one,
// a flag with no profile for one, runs nothing).
func launcherSandboxedLaunch(args []string) (handled, runs bool) {
	_, ok, err := parseSandboxCLI(args)
	return ok, ok && err == nil
}
