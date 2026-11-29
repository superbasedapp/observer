package vtcode

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestVTCodeStateHomeFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the
// hermes first-run #14 rule): XDG_STATE_HOME and XDG_CACHE_HOME belong to the
// account's real home, so a process whose home is isolated (a scratch HOME)
// must read neither, or a throwaway daemon watches the real VT Code archive
// and reads its update-check cache. A process that is not isolated keeps
// honouring both. Not parallel: it stages process-wide crossmount state.
func TestVTCodeStateHomeFollowsTheHomeIsolationRule(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG_STATE_HOME is read on a Linux process only")
	}
	state := filepath.Join(t.TempDir(), "real-profile", "state")
	cache := filepath.Join(t.TempDir(), "real-profile", "cache")
	wantRoot := filepath.Join(state, "vtcode", sessionsDirName)
	wantVersion := filepath.Join(cache, "vtcode", updateCheckFileName)
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("XDG_CACHE_HOME", cache)
	env := map[string]string{"XDG_STATE_HOME": state, "XDG_CACHE_HOME": cache}

	// The control: not isolated, both variables are honoured.
	if roots := defaultStateRootsWith(func(k string) string { return env[k] }); !slices.Contains(roots, wantRoot) {
		t.Fatalf("roots = %v, want XDG_STATE_HOME root %s for a process that is not isolated", roots, wantRoot)
	}
	if got := versionFileForStateRootWith(wantRoot, func(k string) string { return env[k] }); got != wantVersion {
		t.Fatalf("version file = %q, want %q for a process that is not isolated", got, wantVersion)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	roots := defaultStateRoots()
	if slices.Contains(roots, wantRoot) {
		t.Fatalf("an isolated process read XDG_STATE_HOME: roots = %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
	if got := versionFileForStateRoot(wantRoot); got != "" {
		t.Fatalf("an isolated process read XDG_CACHE_HOME: version file = %q", got)
	}
}
