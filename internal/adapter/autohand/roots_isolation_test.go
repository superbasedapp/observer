package autohand

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestAutohandHomeFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the hermes
// first-run #14 rule): AUTOHAND_HOME belongs to the account's real home, so
// a process whose home is isolated (a scratch HOME or USERPROFILE) must not
// read it, or a throwaway daemon watches the real Autohand store. A process
// that is not isolated keeps honouring it. Not parallel: it stages
// process-wide crossmount state.
func TestAutohandHomeFollowsTheHomeIsolationRule(t *testing.T) {
	relocated := filepath.Join(t.TempDir(), "real-profile", "autohand")
	want := filepath.Clean(filepath.Join(relocated, sessionsDirName))
	t.Setenv("AUTOHAND_HOME", relocated)

	// The control: not isolated, AUTOHAND_HOME is honoured.
	if roots := rootPaths(defaultRootSpecsWith(func(k string) string {
		if k == "AUTOHAND_HOME" {
			return relocated
		}
		return ""
	})); !slices.Contains(roots, want) {
		t.Fatalf("roots = %v, want AUTOHAND_HOME root %s for a process that is not isolated", roots, want)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	roots := rootPaths(defaultRootSpecs())
	if slices.Contains(roots, want) {
		t.Fatalf("an isolated process read AUTOHAND_HOME: roots = %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
}
