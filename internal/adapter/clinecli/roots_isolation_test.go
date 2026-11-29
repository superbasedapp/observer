package clinecli

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// TestClineDirFollowsTheHomeIsolationRule pins GWE2E-SEC-4 (the hermes
// first-run #14 rule): CLINE_DIR and CLINE_DATA_DIR belong to the account's
// real home, so a process whose home is isolated (a scratch HOME or
// USERPROFILE) must read neither, or a throwaway daemon watches the real
// Cline CLI store. A process that is not isolated keeps honouring both. Not
// parallel: it stages process-wide crossmount state.
func TestClineDirFollowsTheHomeIsolationRule(t *testing.T) {
	relocated := filepath.Clean(filepath.Join(t.TempDir(), "real-profile", ".cline"))
	data := filepath.Clean(filepath.Join(t.TempDir(), "real-profile", "cline-data"))
	t.Setenv("CLINE_DIR", relocated)
	t.Setenv("CLINE_DATA_DIR", data)
	env := map[string]string{"CLINE_DIR": relocated, "CLINE_DATA_DIR": data}
	getenv := func(k string) string { return env[k] }

	// The control: not isolated, both variables are honoured.
	if roots := defaultRootsWith(getenv); !slices.Contains(roots, relocated) {
		t.Fatalf("roots = %v, want CLINE_DIR %s for a process that is not isolated", roots, relocated)
	}
	if got := dataRootsFrom(getenv, runtime.GOOS); !slices.Contains(got, data) {
		t.Fatalf("data roots = %v, want CLINE_DATA_DIR %s for a process that is not isolated", got, data)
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
	if slices.Contains(roots, relocated) {
		t.Fatalf("an isolated process read CLINE_DIR: roots = %v", roots)
	}
	for _, r := range roots {
		if !crossmount.PathUnder(scratch, r) {
			t.Fatalf("root %s is outside the scratch home %s: %v", r, scratch, roots)
		}
	}
	if got := defaultDataRoots(); len(got) != 0 {
		t.Fatalf("an isolated process read CLINE_DATA_DIR: data roots = %v", got)
	}
}
