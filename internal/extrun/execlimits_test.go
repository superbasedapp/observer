package extrun

import (
	"maps"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// TestExecLimitStates pins the runner's guaranteed hold on each XL-1 limit
// key, one case per OS row of the table (and the OSes it names none for).
func TestExecLimitStates(t *testing.T) {
	t.Parallel()
	linux := map[string]CapState{
		"wall_ms": CapEnforced, "output_bytes": CapEnforced,
		"cpu_ms": CapBestEffort, "memory_bytes": CapBestEffort, "pids": CapBestEffort,
	}
	unix := map[string]CapState{"wall_ms": CapEnforced, "output_bytes": CapEnforced, "cpu_ms": CapBestEffort}
	windows := map[string]CapState{
		"wall_ms": CapEnforced, "output_bytes": CapEnforced,
		"cpu_ms": CapBestEffort, "memory_bytes": CapEnforced, "pids": CapEnforced,
	}
	plan9 := map[string]CapState{"wall_ms": CapBestEffort, "output_bytes": CapEnforced}
	cases := []struct {
		goos string
		want map[string]CapState
	}{
		{"linux", linux},
		{"darwin", unix},
		{"freebsd", unix},
		{"netbsd", unix},
		{"openbsd", unix},
		{"dragonfly", unix},
		{"solaris", unix},
		{"illumos", unix},
		{"aix", unix},
		{"windows", windows},
		{"plan9", plan9},
		// Not grounded, or cannot start a process: nothing is claimed.
		{"android", map[string]CapState{}},
		{"ios", map[string]CapState{}},
		{"js", map[string]CapState{}},
		{"wasip1", map[string]CapState{}},
		{"", map[string]CapState{}},
		{"Linux", map[string]CapState{}},
	}
	for _, tc := range cases {
		if got := ExecLimitStates(tc.goos); !maps.Equal(got, tc.want) {
			t.Errorf("ExecLimitStates(%q) = %v, want %v", tc.goos, got, tc.want)
		}
	}
	// The map is the caller's own: changing it changes no later answer.
	m := ExecLimitStates("linux")
	m["wall_ms"] = CapOff
	if ExecLimitStates("linux")["wall_ms"] != CapEnforced {
		t.Fatal("a caller's change to the returned map leaked into the table")
	}
}

// TestExecLimitStatesUseTheXL1Keys: every key the table names is a C3-4
// limit key (the backend registry's own vocabulary), and every state is a
// claim (enforced or best effort; an unheld key is absent).
func TestExecLimitStatesUseTheXL1Keys(t *testing.T) {
	t.Parallel()
	keys := sandboxbackend.ExecLimitKeys()
	consts := map[string]string{
		execLimitWallMS: sandboxbackend.ExecLimitWallMS, execLimitCPUMS: sandboxbackend.ExecLimitCPUMS,
		execLimitMemoryBytes: sandboxbackend.ExecLimitMemoryBytes, execLimitOutputBytes: sandboxbackend.ExecLimitOutputBytes,
		execLimitPids: sandboxbackend.ExecLimitPids,
	}
	for ours, theirs := range consts {
		if ours != theirs {
			t.Errorf("limit key %q differs from the registry's %q", ours, theirs)
		}
	}
	for _, fam := range execLimitFamilies {
		for _, goos := range fam.goos {
			for k, s := range ExecLimitStates(goos) {
				if !slices.Contains(keys, k) {
					t.Errorf("%s: key %q is not a C3-4 limit key %v", goos, k, keys)
				}
				if s != CapEnforced && s != CapBestEffort {
					t.Errorf("%s %s: state %q is not a claim", goos, k, s)
				}
			}
		}
	}
}

// strength orders the cap states for the table check.
var strength = map[CapState]int{"": 0, CapOff: 0, CapNotEnforced: 0, CapBestEffort: 1, CapEnforced: 2}

// TestExecLimitFamiliesTable checks the table's own shape: no OS in two
// rows, no key twice in a row, every mechanism in the mechanism table, and a
// partial state never stronger than its mechanism's.
func TestExecLimitFamiliesTable(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for i, fam := range execLimitFamilies {
		if len(fam.goos) == 0 || len(fam.holds) == 0 {
			t.Errorf("row %d is empty: %+v", i, fam)
		}
		for _, g := range fam.goos {
			if seen[g] {
				t.Errorf("%s is in two rows", g)
			}
			seen[g] = true
		}
		keys := map[string]bool{}
		for _, h := range fam.holds {
			if keys[h.key] {
				t.Errorf("row %v names %s twice", fam.goos, h.key)
			}
			keys[h.key] = true
			if _, ok := mechanismStates[h.mech]; !ok {
				t.Errorf("row %v %s: mechanism %q is not in the mechanism table", fam.goos, h.key, h.mech)
			}
			if h.partial != "" && strength[h.partial] > strength[MechanismState(h.mech)] {
				t.Errorf("row %v %s: partial %q is stronger than %s's %q", fam.goos, h.key, h.partial, h.mech, MechanismState(h.mech))
			}
		}
	}
}
