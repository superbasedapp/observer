package mistralcode

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestVibeHomeFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the hermes
// first-run #14 rule): VIBE_HOME and MISTRALCODE_GLOBAL_DIR belong to the
// account's real home, so a process whose home is isolated (a scratch HOME
// or USERPROFILE) must read neither, or a throwaway daemon watches the real
// vibe and IDE stores. A process that is not isolated keeps honouring both.
// Not parallel: it stages process-wide crossmount state.
func TestVibeHomeFollowsTheHomeIsolationRule(t *testing.T) {
	vibe := filepath.Join(t.TempDir(), "real-profile", "vibe")
	global := filepath.Join(t.TempDir(), "real-profile", "mistralcode")
	wantVibe := filepath.Clean(filepath.Join(vibe, "logs", "session"))
	wantIDE := filepath.Clean(filepath.Join(global, ideSessionsDirName))
	t.Setenv("VIBE_HOME", vibe)
	t.Setenv(ideGlobalDirEnv, global)
	env := map[string]string{"VIBE_HOME": vibe, ideGlobalDirEnv: global}

	// The control: not isolated, both variables are honoured.
	roots := defaultRootsWith(func(k string) string { return env[k] })
	for _, want := range []string{wantVibe, wantIDE} {
		if !slices.Contains(roots, want) {
			t.Fatalf("roots = %v, want %s for a process that is not isolated", roots, want)
		}
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	roots = defaultRoots()
	for _, bad := range []string{wantVibe, wantIDE} {
		if slices.Contains(roots, bad) {
			t.Fatalf("an isolated process read a relocation variable (%s): roots = %v", bad, roots)
		}
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
}
