//go:build !sbo_omit_terminals && !sbo_omit_terminals_sandbox && !windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSessionWaitUnlinked pins which backends a session wait is refused
// for: the hosted rows (their box sends no session id back), never a local
// row or an unknown id.
func TestSessionWaitUnlinked(t *testing.T) {
	for _, tc := range []struct {
		backend string
		want    bool
	}{
		{"sandhold", true},
		{"e2b", true},
		{" sandhold ", true},
		{"openshell-org", true},
		{"bwrap", false},
		{"auto", false},
		{"", false},
		{"no-such-row", false},
	} {
		if got := sessionWaitUnlinked(tc.backend); got != tc.want {
			t.Errorf("sessionWaitUnlinked(%q) = %v, want %v", tc.backend, got, tc.want)
		}
	}
}

// TestLaunchCLISessionWaitOnAHostedRow: `observer launch --sandbox sandhold
// --detach --wait session` is refused as usage before the daemon is asked,
// and says to wait for the exit instead.
func TestLaunchCLISessionWaitOnAHostedRow(t *testing.T) {
	requireTerminalsActive(t)
	f := newFakeTermsvc()
	f.probe = liveProbe()
	serveFakeDaemon(t, f)
	out, _, code := runVerb(t, "launch", "claude", "--project", "/r", "--sandbox", "sandhold", "--detach", "--wait", "session", "--json")
	if code != launchExitUsage {
		t.Fatalf("exit = %d, want %d (%s)", code, launchExitUsage, out)
	}
	var e launchErrorJSON
	if err := json.Unmarshal([]byte(out), &e); err != nil || e.Error.Code != "invalid_request" || !strings.Contains(e.Error.Message, "--wait session cannot be met") || !strings.Contains(e.Error.Message, "exit") {
		t.Fatalf("error json = %q (%v)", out, err)
	}
	if len(f.specs) != 0 {
		t.Fatalf("a refused launch reached the terminal service: %+v", f.specs)
	}
}
