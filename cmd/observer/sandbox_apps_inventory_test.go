//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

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

// sandboxAppsSettingsInventory is the [terminal.sandbox.apps] inventory
// (the SDK sandbox facility, docs/sdk-sandbox.md). Every key is local-only:
// it sets the limits of the person's own AI apps on their own machine, and
// no settings.pin row or managed sandbox body field names it. What an
// organization does decide still bounds the boxes: its managed sandbox body
// decides whether app boxes run at all and on which backends (enabled and
// backends), the hosted caps it pins (max_run_minutes, daily_box_minutes)
// still bound every box, and on the SandHold row the row's own lifetimes,
// which its hosted_sandhold body lowers, bound an app box too. Its node
// home is the App sandbox limits group in the Sandbox isolation settings
// (SandboxSettingsCard.tsx).
var sandboxAppsSettingsInventory = map[string]adminHome{
	"backend":              {Local: "which of the person's own connected backends holds their apps' boxes; the org's managed sandbox body decides through enabled and backends whether a backend may hold boxes at all"},
	"timeout_seconds":      {Local: "an app box's lifetime on the person's own machine; on the SandHold row the row's own timeout_seconds (which the org's hosted_sandhold body lowers) and the hosted max_run_minutes an org pins still lower it"},
	"max_lifetime_seconds": {Local: "how long the person's own apps may keep one box; on the SandHold row the row's own max_lifetime_seconds (which the org's hosted_sandhold body lowers) and the hosted max_run_minutes an org pins still lower it"},
	"boxes_at_once":        {Local: "a per-app limit the person sets for their own apps; an org has no fleet-wide value for it"},
	"runs_per_minute":      {Local: "a per-app limit the person sets for their own apps; an org has no fleet-wide value for it"},
	"box_minutes_per_day":  {Local: "a per-app limit the person sets for their own apps; the hosted daily_box_minutes cap an org pins still bounds every box"},
}

// TestSandboxAppsSettingsInventory walks every [terminal.sandbox.apps] key:
// each has a row and a node home in the App sandbox limits group of the
// Sandbox isolation card, and no local-only key is a settings.pin row.
func TestSandboxAppsSettingsInventory(t *testing.T) {
	card, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "components", "SandboxSettingsCard.tsx"))
	if err != nil {
		t.Fatalf("read the card: %v", err)
	}
	typ := reflect.TypeOf(config.TerminalSandboxAppsConfig{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		key := strings.SplitN(typ.Field(i).Tag.Get("toml"), ",", 2)[0]
		if key == "" || key == "-" {
			continue
		}
		seen[key] = true
		home, ok := sandboxAppsSettingsInventory[key]
		if !ok {
			t.Errorf("[terminal.sandbox.apps].%s has no inventory row", key)
			continue
		}
		if !strings.Contains(string(card), `"`+key+`"`) {
			t.Errorf("[terminal.sandbox.apps].%s has no node home in the App sandbox limits group", key)
		}
		if home.Local == "" {
			t.Errorf("[terminal.sandbox.apps].%s: every key is local-only (no settings.pin row or managed body field names it)", key)
		}
		if nodegov.IsPinnableKey(sandboxPinPrefix + "apps." + key) {
			t.Errorf("[terminal.sandbox.apps].%s: a local-only key is a settings.pin row", key)
		}
	}
	for key := range sandboxAppsSettingsInventory {
		if !seen[key] {
			t.Errorf("inventory row %q names no [terminal.sandbox.apps] key", key)
		}
	}
}
