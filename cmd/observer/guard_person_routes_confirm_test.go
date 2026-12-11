//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import "testing"

// TestPersonConfirmNamesMatchTheHostedOnes keeps the spelled-out confirm
// header and cookie that TestPersonOnlyRoutesAreGuarded sends equal to the
// ones a hosted sandbox write reads, so the probe still reaches the refusal
// behind the confirm check.
func TestPersonConfirmNamesMatchTheHostedOnes(t *testing.T) {
	if personConfirmHeader != hostedConfirmHeader {
		t.Errorf("personConfirmHeader = %q, want hostedConfirmHeader %q", personConfirmHeader, hostedConfirmHeader)
	}
	if personConfirmCookie != hostedConfirmCookie {
		t.Errorf("personConfirmCookie = %q, want hostedConfirmCookie %q", personConfirmCookie, hostedConfirmCookie)
	}
}
