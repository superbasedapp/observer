package muse

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestMuseDataHomeFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the hermes
// first-run #14 rule): XDG_DATA_HOME belongs to the account's real home, so a
// process whose home is isolated (a scratch HOME) must not read it, or a
// throwaway daemon watches the real Muse store. A process that is not
// isolated keeps honouring it. Not parallel: it stages process-wide
// crossmount state.
func TestMuseDataHomeFollowsTheHomeIsolationRule(t *testing.T) {
	xdg := filepath.Join(t.TempDir(), "real-profile", "share")
	want := filepath.Join(xdg, "muse", "sessions")
	t.Setenv("XDG_DATA_HOME", xdg)

	// The control: not isolated, XDG_DATA_HOME is honoured.
	if roots := defaultRootsWith(func(k string) string {
		if k == "XDG_DATA_HOME" {
			return xdg
		}
		return ""
	}); !slices.Contains(roots, want) {
		t.Fatalf("roots = %v, want XDG_DATA_HOME root %s for a process that is not isolated", roots, want)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	roots := defaultRoots()
	if slices.Contains(roots, want) {
		t.Fatalf("an isolated process read XDG_DATA_HOME: roots = %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
}
