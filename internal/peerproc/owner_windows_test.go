//go:build windows

package peerproc

import (
	"os"
	"os/exec"
	"testing"
)

// TestProcessSIDReadsThisAccount: the SID lookup Owner falls to for any
// process but the daemon's own reads this account for this process and for
// a child it starts (the shortcut for the daemon's own pid is not taken).
func TestProcessSIDReadsThisAccount(t *testing.T) {
	self := Self()
	if self.SID == "" {
		t.Fatal("Self() read no SID")
	}
	sid, err := processSID(uint32(os.Getpid()))
	if err != nil || sid != self.SID {
		t.Fatalf("processSID(self) = %q, %v; want %q", sid, err, self.SID)
	}
	cmd := exec.Command("ping", "-n", "3", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skipf("no child process: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	sid, err = processSID(uint32(cmd.Process.Pid))
	if err != nil || sid != self.SID {
		t.Fatalf("processSID(child) = %q, %v; want %q", sid, err, self.SID)
	}
}
