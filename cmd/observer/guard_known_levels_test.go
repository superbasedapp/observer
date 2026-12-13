package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestGuardKnownLevelsMatchCobra pins the guard's known cobra levels
// (policy.CobraKnownLevels, v1.49.2 lane GUARD D2-2) to the command tree: at
// each level the guard reads a flag one way, so its flag set must be
// exactly the one cobra's Find reads there (stripFlags over the level's own
// and inherited flags, before the help flag is declared): a flag with a
// NoOptDefVal (a boolean) takes no value, any other flag takes the next
// argument. A flag added to the command and not to the guard, or the other
// way round, fails here.
//
// The guard declares the full build's flags. A build that leaves a level's
// verb out (its stand-in refuses every line) is skipped, and a build that
// leaves out a component contributing flags to the level
// (knownLevelParts) is checked as a subset: every flag cobra declares there
// is the guard's, read the same way. A flag the guard knows and that build
// does not is one cobra refuses as unknown, so the line never runs.
func TestGuardKnownLevelsMatchCobra(t *testing.T) {
	levels := policy.CobraKnownLevels()
	if _, ok := levels[""]; !ok {
		t.Fatal("the root is not a known level")
	}
	for level, want := range levels {
		if level != "" && verbCompiledOut(level) {
			t.Logf("level %q: not in this build", level)
			continue
		}
		partial := false
		for _, id := range knownLevelParts[level] {
			partial = partial || compiledOut(id)
		}
		root := newRootCmd()
		c := root
		if level != "" {
			found, rest, err := root.Find(strings.Fields(level))
			if err != nil || len(rest) != 0 || found.CommandPath() != "observer "+level {
				t.Fatalf("level %q: cobra finds %q (rest %q, err %v)", level, found.CommandPath(), rest, err)
			}
			c = found
		}
		_ = c.LocalFlags() // merges the inherited persistent flags, as stripFlags does
		var boolean, value []string
		c.Flags().VisitAll(func(f *pflag.Flag) {
			names := []string{"--" + f.Name}
			if f.Shorthand != "" {
				names = append(names, "-"+f.Shorthand)
			}
			for _, n := range names {
				if f.NoOptDefVal != "" {
					boolean = append(boolean, n)
				} else {
					value = append(value, n)
				}
			}
		})
		slices.Sort(boolean)
		slices.Sort(value)
		if partial {
			for _, n := range boolean {
				if !slices.Contains(want[0], n) {
					t.Errorf("level %q: cobra's boolean %s is not one of the guard's booleans %q", level, n, want[0])
				}
			}
			for _, n := range value {
				if !slices.Contains(want[1], n) {
					t.Errorf("level %q: cobra's value flag %s is not one of the guard's value flags %q", level, n, want[1])
				}
			}
			continue
		}
		if !slices.Equal(boolean, want[0]) {
			t.Errorf("level %q: cobra's booleans %q, the guard's %q", level, boolean, want[0])
		}
		if !slices.Equal(value, want[1]) {
			t.Errorf("level %q: cobra's value flags %q, the guard's %q", level, value, want[1])
		}
	}
}

// knownLevelParts names, per known level, the components whose build adds
// flags to the level's command (mergeSecurityScanCmds: the dependency scan
// carries the history scan's flags only when security.deps is built).
var knownLevelParts = map[string][]string{
	"security scan": {"security.deps"},
}
