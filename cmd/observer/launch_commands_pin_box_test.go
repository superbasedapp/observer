//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

// launch_commands_pin_box_test.go adds the box assessment's command to
// TestEveryLaunchCommandAsks, under the build tags that compile it, so an
// omit-tag build that drops it does not read the row as stale. The command starts
// no agent, but it spends box minutes and sends a project copy to a hosted
// provider, so an agent's shell is asked about it like a launch.
func init() {
	launchCommandSamples["security assess box"] = "security assess box --steps sast"
}
