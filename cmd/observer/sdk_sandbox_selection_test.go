//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox_selection_test.go holds the app sandbox selection test that
// picks the SandHold row (sandholdComponent), which
// sbo_omit_terminals_sandbox_sandhold leaves out, so it carries that tag.

// TestSDKSandboxRealSelection: with no stubs, the component is off until
// a [components] block selects it, and the SandHold row is picked once its
// driver is selected and the node is known.
func TestSDKSandboxRealSelection(t *testing.T) {
	requireUnstampedBuild(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SANDHOLD_URL", "https://node.example.com")
	cfg := config.Default()
	cfg.Terminal.Sandbox.Backends = []string{sandboxremote.VendorSandHold}
	if sdkSandboxSelected(componentSnapshotForConfig(cfg)) {
		t.Fatal("selected with no [components] block")
	}
	if _, ref := sdkResolveTarget(cfg); ref == nil || ref.Code != sdksandbox.CodeNoBackend {
		t.Fatalf("a backend was picked with no driver selected: %v", ref)
	}
	cfg.Components = config.ComponentsConfig{Add: []string{sdkSandboxComponent, sandholdComponent}}
	if !sdkSandboxSelected(componentSnapshotForConfig(cfg)) {
		t.Fatal("not selected by the block")
	}
	tg, ref := sdkResolveTarget(cfg)
	if ref != nil || tg.Backend != sandboxremote.VendorSandHold || tg.Endpoint == "" {
		t.Fatalf("target = %+v, %v", tg, ref)
	}
}
