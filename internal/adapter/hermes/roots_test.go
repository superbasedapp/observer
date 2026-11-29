package hermes

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestHermesHomeFollowsTheHomeIsolationRule pins first-run #14 (2026-11-26):
// HERMES_HOME belongs to the account's real home, so a process whose home is
// isolated (a scratch HOME or USERPROFILE) must not read it, or a throwaway
// daemon watches the real Hermes store and Get started counts sessions from
// a Hermes the scratch home never had. A process that is not isolated keeps
// honouring it. Not parallel: it stages process-wide crossmount state.
func TestHermesHomeFollowsTheHomeIsolationRule(t *testing.T) {
	relocated := filepath.Join(t.TempDir(), "real-profile", "hermes")
	t.Setenv("HERMES_HOME", relocated)

	// The control: not isolated, HERMES_HOME is honoured.
	if roots := defaultRootsWith(func(k string) string {
		if k == "HERMES_HOME" {
			return relocated
		}
		return ""
	}); !slices.Contains(roots, filepath.Clean(relocated)) {
		t.Fatalf("roots = %v, want HERMES_HOME %s for a process that is not isolated", roots, relocated)
	}

	// An isolated process: the resolved home (HOME, USERPROFILE on Windows)
	// is a scratch folder, not the account's real home.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	roots := defaultRoots()
	if slices.Contains(roots, filepath.Clean(relocated)) {
		t.Fatalf("an isolated process read HERMES_HOME: roots = %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
}
