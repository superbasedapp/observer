//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

// launch_commands_pin_sandhold_test.go adds the SandHold CLI box commands
// (sandbox_sandhold_exec_cmd.go) to TestEveryLaunchCommandAsks, under the
// build tags that compile them, so an omit-tag build that drops them does
// not read the rows as stale. From the fork's file of the same name; its
// retired hidden `sandbox launch` is not on this tree.
func init() {
	// One command in a fresh SandHold box; the command may be an agent.
	launchCommandSamples["sandbox run"] = "sandbox run -- claude -p hi"
	// An interactive terminal in a fresh SandHold box.
	launchCommandSamples["sandbox shell"] = "sandbox shell --keep"
}
