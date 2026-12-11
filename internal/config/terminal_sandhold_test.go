package config

import (
	"strings"
	"testing"
)

// TestValidateTerminalSandboxSandholdBlock is the fork's
// TestValidateTerminalSandboxSandholdBackend on this tree's
// [terminal.sandbox.sandhold] keys: a sound block and an empty one pass,
// every bad value is refused with an error that names the block, and the
// row is chosen through backends, never through the bwrap-only backend key.
// (The fork's url, issuer, allow, commands, workspace and max_upload_mb keys
// are not on this tree: the node and its issuer come from the connection,
// the network from the org policy and the person's egress list.)
func TestValidateTerminalSandboxSandholdBlock(t *testing.T) {
	ok := TerminalSandboxSandHoldConfig{
		Template:           "python",
		BoxBinary:          "/opt/observer/box/observer",
		TimeoutSeconds:     600,
		MaxLifetimeSeconds: 3600,
	}
	if err := validateTerminalSandboxSandHold(ok); err != nil {
		t.Fatalf("a sound sandhold block was refused: %v", err)
	}
	if err := validateTerminalSandboxSandHold(TerminalSandboxSandHoldConfig{}); err != nil {
		t.Fatalf("an empty sandhold block was refused: %v", err)
	}
	cases := map[string]func(*TerminalSandboxSandHoldConfig){
		"timeout below a minute":       func(c *TerminalSandboxSandHoldConfig) { c.TimeoutSeconds = 59 },
		"timeout above a day":          func(c *TerminalSandboxSandHoldConfig) { c.TimeoutSeconds = 86401 },
		"negative timeout":             func(c *TerminalSandboxSandHoldConfig) { c.TimeoutSeconds = -1 },
		"lifetime above 30 days":       func(c *TerminalSandboxSandHoldConfig) { c.MaxLifetimeSeconds = 30*86400 + 1 },
		"lifetime below the timeout":   func(c *TerminalSandboxSandHoldConfig) { c.MaxLifetimeSeconds = 300 },
		"lifetime below the default":   func(c *TerminalSandboxSandHoldConfig) { c.TimeoutSeconds, c.MaxLifetimeSeconds = 0, 600 },
		"multiline template":           func(c *TerminalSandboxSandHoldConfig) { c.Template = "a\nb" },
		"template with spaces around":  func(c *TerminalSandboxSandHoldConfig) { c.Template = " python" },
		"template over 256 characters": func(c *TerminalSandboxSandHoldConfig) { c.Template = strings.Repeat("x", 257) },
		"relative box binary":          func(c *TerminalSandboxSandHoldConfig) { c.BoxBinary = "bin/observer" },
	}
	for name, mutate := range cases {
		c := ok
		mutate(&c)
		err := validateTerminalSandboxSandHold(c)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "terminal.sandbox.sandhold") {
			t.Errorf("%s: error %q does not name the block", name, err)
		}
	}
	// The row is listed in backends; the backend key names the bwrap
	// profile only, and its refusal says where sandhold goes.
	err := validateTerminalSandbox(TerminalSandboxConfig{Backend: "sandhold"})
	if err == nil || !strings.Contains(err.Error(), "terminal.sandbox.backends") {
		t.Errorf("backend = sandhold: %v", err)
	}
}
