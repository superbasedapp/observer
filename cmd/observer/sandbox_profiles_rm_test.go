//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestProfilesRmAsksFirst: without --yes and with no terminal to ask in,
// `sandbox profiles rm` refuses before it contacts the node, and names
// --yes (org-path finding, 2026-12-02).
func TestProfilesRmAsksFirst(t *testing.T) {
	cmd := newProfilesRmCmd(func(string) (sandholdCLIConn, error) {
		t.Fatal("rm contacted the node before it was confirmed")
		return sandholdCLIConn{}, nil
	})
	cmd.SetArgs([]string{"w4-shielded"})
	cmd.SetIn(strings.NewReader(""))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("err = %v, want a refusal naming --yes", err)
	}
	if cmd.Flags().Lookup("yes") == nil || cmd.Flags().ShorthandLookup("y") == nil {
		t.Fatal("no --yes/-y flag")
	}
}
