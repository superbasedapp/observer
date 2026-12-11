//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/policyfam/nodegov"
)

// sandboxSandHoldSettingsInventory is the [terminal.sandbox.sandhold]
// inventory. Every key is local-only in phase 1: the row runs on the
// person's own SandHold node, which an organization neither names nor
// governs (the org path is a later lane). Its node home is the SandHold card
// in the Sandbox isolation settings (SandholdConnect.tsx).
var sandboxSandHoldSettingsInventory = map[string]adminHome{
	"template":             {Local: "a template on the person's own node; an org has no fleet-wide value for it"},
	"box_binary":           {Local: "a machine path; an org has no fleet-wide value for it"},
	"timeout_seconds":      {Local: "the lifetime of a box on the person's own node; the [terminal.sandbox.hosted] caps an org pins still bound it"},
	"max_lifetime_seconds": {Local: "how long the keep-alive holds a box on the person's own node; the hosted daily box-minute cap still bounds it"},
	"allow_pause":          {Local: "the person's own choice about a box on their own node; SandHold offers no pause today, so the key changes no request"},
}

// TestSandboxSandHoldSettingsInventory walks every
// [terminal.sandbox.sandhold] key: each has a row and a node home in the
// SandHold card, and no local-only key is a settings.pin row.
func TestSandboxSandHoldSettingsInventory(t *testing.T) {
	card, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "components", "SandholdConnect.tsx"))
	if err != nil {
		t.Fatalf("read the card: %v", err)
	}
	typ := reflect.TypeOf(config.TerminalSandboxSandHoldConfig{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		key := strings.SplitN(typ.Field(i).Tag.Get("toml"), ",", 2)[0]
		if key == "" || key == "-" {
			continue
		}
		seen[key] = true
		home, ok := sandboxSandHoldSettingsInventory[key]
		if !ok {
			t.Errorf("[terminal.sandbox.sandhold].%s has no inventory row", key)
			continue
		}
		if !strings.Contains(string(card), `"`+key+`"`) {
			t.Errorf("[terminal.sandbox.sandhold].%s has no node home in the SandHold card", key)
		}
		if home.Local == "" {
			t.Errorf("[terminal.sandbox.sandhold].%s: every key is local-only in phase 1", key)
		}
		if nodegov.IsPinnableKey(sandboxPinPrefix + "sandhold." + key) {
			t.Errorf("[terminal.sandbox.sandhold].%s: a local-only key is a settings.pin row", key)
		}
	}
	for key := range sandboxSandHoldSettingsInventory {
		if !seen[key] {
			t.Errorf("inventory row %q names no [terminal.sandbox.sandhold] key", key)
		}
	}
}
