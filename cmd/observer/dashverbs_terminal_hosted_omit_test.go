//go:build sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals

package main

import "testing"

// hostedActiveForTest is a no-op in a build without the sandbox module: there
// is no hosted driver and no gate on the `sandbox hosted` verbs.
func hostedActiveForTest(t *testing.T, _ bool) { t.Helper() }
