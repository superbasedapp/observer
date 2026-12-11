package guard

import (
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/integration"
)

// TestLaunchVerbsForPolicyMatchRegistry (round 9, S4): the guard gives the
// policy every launcher verb the integration registry declares and each of
// its aliases, and maps each alias to its verb, so an alias the guard
// drops (an agent running `observer agy` unasked) fails here.
func TestLaunchVerbsForPolicyMatchRegistry(t *testing.T) {
	verbs, aliases := launchVerbsForPolicy(), launchVerbAliasesForPolicy()
	want := map[string]bool{}
	nAliases := 0
	for _, tool := range integration.Tools() {
		c, ok := integration.For(tool)
		if !ok || c.Handoff.Launch == nil || c.Handoff.Launch.Subcommand == "" {
			continue
		}
		l := c.Handoff.Launch
		want[l.Subcommand] = true
		if !slices.Contains(verbs, l.Subcommand) {
			t.Errorf("%s: verb %q is not in the policy's list", tool, l.Subcommand)
		}
		if v, ok := aliases[l.Subcommand]; ok {
			t.Errorf("%s: verb %q is mapped as an alias of %q", tool, l.Subcommand, v)
		}
		for _, a := range l.Aliases {
			nAliases++
			want[a] = true
			if !slices.Contains(verbs, a) {
				t.Errorf("%s: alias %q is not in the policy's list", tool, a)
			}
			if aliases[a] != l.Subcommand {
				t.Errorf("%s: alias %q maps to %q, want %q", tool, a, aliases[a], l.Subcommand)
			}
		}
	}
	if nAliases == 0 {
		t.Fatal("the registry declares no launcher alias: the pin reads nothing")
	}
	for _, v := range verbs {
		if !want[v] {
			t.Errorf("policy list holds %q, which the registry does not declare", v)
		}
	}
	if len(aliases) != nAliases {
		t.Errorf("policy alias map holds %d aliases, the registry %d", len(aliases), nAliases)
	}
}
