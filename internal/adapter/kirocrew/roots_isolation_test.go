package kirocrew

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestKiroCrewRelocationFollowsTheHomeIsolationRule pins GWE2E-SEC-4 for the Kiro Crew relocation variable
// (W1-UPKEEP request 3, merge item M25): it belongs to the account's real
// home, so adapter.AbsEnvRoot reads it through crossmount.HomeEnv and a
// process whose home is isolated (a scratch HOME or USERPROFILE) must not
// watch the store it names. A process that is not isolated keeps honouring
// it. Not parallel: it stages process-wide crossmount state.
func TestKiroCrewRelocationFollowsTheHomeIsolationRule(t *testing.T) {
	relocated := filepath.Join(t.TempDir(), "real-profile", "kirocrew")
	want := filepath.Join(relocated, sessionsDir)
	t.Setenv(kirocrewHomeEnv, relocated)

	// The control: not isolated, the variable is honoured.
	if roots := defaultRoots(); !slices.Contains(roots, want) {
		t.Fatalf("roots = %v, want the relocated root %s for a process that is not isolated", roots, want)
	}

	// An isolated process: the resolved home is a scratch folder.
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	crossmount.StageForeignLayoutForTest(t, crossmount.ForeignLayoutForTest{Root: t.TempDir(), RealHome: t.TempDir()})
	if crossmount.IsolationReason() == "" {
		t.Fatal("the staged scratch home should be isolated")
	}
	if roots := defaultRoots(); slices.Contains(roots, want) {
		t.Fatalf("an isolated process read the relocation variable: roots = %v", roots)
	}
}
