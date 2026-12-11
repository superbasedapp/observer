package dashboard

import (
	"net/http"
	"strings"
	"testing"
)

// TestTerminalLaunchForwardsSandboxProfile: the New Terminal picker's
// SandHold profile reaches the fresh launch's spec, trimmed, for that
// launch only (SandHold decision 2026-12-01); the hosted driver checks the
// name and the row.
func TestTerminalLaunchForwardsSandboxProfile(t *testing.T) {
	lm := &fakeLaunchManager{}
	s := newLaunchTestServerWithSandbox(t, lm, &fakeSandboxProber{avail: availableProbe()})
	rec := postTerminalLaunchSandbox(t, s.Handler(), terminalLaunchRequest{
		Tool: "claude-code", ProjectRoot: "/repo", Sandbox: true, SandboxProfile: "  tools  ",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", rec.Code, rec.Body.String())
	}
	if lm.lastFreshSpec.SandboxProfile != "tools" {
		t.Fatalf("SandboxProfile = %q, want tools", lm.lastFreshSpec.SandboxProfile)
	}
}

// TestUnsandboxedLaunchRefusesSandboxProfile: a profile is read by a
// sandboxed launch only, so an unsandboxed launch naming one is refused
// (400) before any launch, never started without it.
func TestUnsandboxedLaunchRefusesSandboxProfile(t *testing.T) {
	lm := &fakeLaunchManager{}
	s := newLaunchTestServerWithSandbox(t, lm, &fakeSandboxProber{avail: availableProbe()})
	rec := postTerminalLaunchSandbox(t, s.Handler(), terminalLaunchRequest{
		Tool: "claude-code", ProjectRoot: "/repo", SandboxProfile: "tools",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sandbox_profile") {
		t.Fatalf("status = %d (body=%s), want 400 naming sandbox_profile", rec.Code, rec.Body.String())
	}
	if lm.lastFreshSpec.Tool != "" {
		t.Fatalf("a launch was made: %+v", lm.lastFreshSpec)
	}
}

// TestGUILaunchRefusesSandboxProfile: a GUI launch has no sandbox, so a
// profile on it is an unsupported field, never silently dropped.
func TestGUILaunchRefusesSandboxProfile(t *testing.T) {
	if f, ok := guiUnsupportedField(terminalLaunchRequest{SandboxProfile: "tools"}); !ok || f != "sandbox_profile" {
		t.Fatalf("guiUnsupportedField = %q, %v", f, ok)
	}
	if f, ok := guiUnsupportedField(terminalLaunchRequest{SandboxProfile: "  "}); ok {
		t.Fatalf("a blank profile was refused as %q", f)
	}
}
