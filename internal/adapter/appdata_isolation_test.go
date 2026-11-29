package adapter

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestAppDataEnvFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the hermes
// first-run #14 rule) for the relocation variables appdata.go reads:
// XDG_STATE_HOME on a Linux process, %APPDATA% and %LOCALAPPDATA% on a
// Windows one, and any variable an adapter reads through HomeAbsEnvRoot. They
// belong to the account's real home, so a process whose home is isolated (a
// scratch HOME or USERPROFILE) must read none of them; a process that is not
// isolated keeps honouring them. The GOOS is injected so both rungs run on
// every host. Not parallel: it stages process-wide crossmount state.
func TestAppDataEnvFollowsTheHomeIsolationRule(t *testing.T) {
	profile := t.TempDir()
	state := filepath.Join(profile, "state")
	roaming := filepath.Join(profile, "Roaming")
	local := filepath.Join(profile, "Local")
	env := map[string]string{"XDG_STATE_HOME": state, "APPDATA": roaming, "LOCALAPPDATA": local}
	for k, v := range env {
		t.Setenv(k, v)
	}
	getenv := func(k string) string { return env[k] }
	native := crossmount.HomeRoot{Path: filepath.Join(t.TempDir(), "me"), OS: crossmount.OSLinux, Origin: "native"}
	nativeWin := crossmount.HomeRoot{Path: native.Path, OS: crossmount.OSWindows, Origin: "native"}

	// The control: not isolated, every variable is honoured.
	if got := nativeLinuxStateHomeWith(native, "linux", getenv); got != state {
		t.Fatalf("XDG_STATE_HOME = %q, want %q for a process that is not isolated", got, state)
	}
	for name, want := range map[string]string{"APPDATA": roaming, "LOCALAPPDATA": local} {
		if got := nativeWindowsEnvDirWith(nativeWin, name, "windows", getenv); got != want {
			t.Fatalf("%s = %q, want %q for a process that is not isolated", name, got, want)
		}
	}
	if got := absEnvRootWith(getenv, "XDG_STATE_HOME"); got != state {
		t.Fatalf("absEnvRootWith = %q, want %q for a process that is not isolated", got, state)
	}
	if got := HomeAbsEnvRoot("XDG_STATE_HOME"); got != state {
		t.Fatalf("HomeAbsEnvRoot = %q, want %q for a process that is not isolated", got, state)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	if got := nativeLinuxStateHomeWith(native, "linux", homeEnv()); got != "" {
		t.Fatalf("an isolated process read XDG_STATE_HOME: %q", got)
	}
	for _, name := range []string{"APPDATA", "LOCALAPPDATA"} {
		if got := nativeWindowsEnvDirWith(nativeWin, name, "windows", homeEnv()); got != "" {
			t.Fatalf("an isolated process read %s: %q", name, got)
		}
	}
	if got := HomeAbsEnvRoot("XDG_STATE_HOME"); got != "" {
		t.Fatalf("an isolated process read XDG_STATE_HOME through HomeAbsEnvRoot: %q", got)
	}
	scratchHome := crossmount.HomeRoot{Path: scratch, OS: crossmount.OSLinux, Origin: "native"}
	roots := AppDataRoots(scratchHome, AppDataSpec{Name: "poolside", Shapes: ShapeXDGState})
	if slices.Contains(roots, filepath.Join(state, "poolside")) {
		t.Fatalf("an isolated process listed the XDG_STATE_HOME root: %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
}
