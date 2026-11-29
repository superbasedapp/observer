package codex

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestOpenInterpreterDesktopAppDataFollowsTheHomeIsolationRule pins GWE2E-SEC-4 for the %APPDATA% read of
// the Open Interpreter desktop store (codex/openinterpreter.go) (W1-UPKEEP request 4, merge item M25):
// %APPDATA% belongs to the account's real profile, so it is read through
// crossmount.HomeEnv and a process whose home is isolated (a scratch HOME or
// USERPROFILE) resolves the conventional layout under its own home instead.
// The GOOS is injected so the Windows rung runs on every host. Not parallel:
// it stages process-wide crossmount state.
func TestOpenInterpreterDesktopAppDataFollowsTheHomeIsolationRule(t *testing.T) {
	resolve := func(h crossmount.HomeRoot, getenv func(string) string) string {
		roots := NewOpenInterpreter().desktopStoreRootsWith(h, "windows", getenv)
		if len(roots) == 0 {
			return ""
		}
		return roots[0]
	}
	roaming := filepath.Join(t.TempDir(), "real-profile", "Roaming")
	t.Setenv("APPDATA", roaming)
	native := crossmount.HomeRoot{Path: filepath.Join(t.TempDir(), "me"), OS: crossmount.OSWindows, Origin: "native"}

	// The control: not isolated, %APPDATA% is honoured.
	if got := resolve(native, crossmount.HomeEnv("", nil)); !strings.HasPrefix(got, roaming) {
		t.Fatalf("path = %q, want it under %%APPDATA%% %s for a process that is not isolated", got, roaming)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	scratchHome := crossmount.HomeRoot{Path: scratch, OS: crossmount.OSWindows, Origin: "native"}
	got := resolve(scratchHome, crossmount.HomeEnv("", nil))
	if strings.HasPrefix(got, roaming) {
		t.Fatalf("an isolated process read %%APPDATA%%: %q", got)
	}
	if !strings.HasPrefix(got, filepath.Join(scratch, "AppData", "Roaming")) {
		t.Fatalf("path = %q, want the conventional layout under the scratch home %s", got, scratch)
	}
}
