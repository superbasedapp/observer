package guard

import (
	"maps"
	"slices"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/integration"
)

// policyLaunch is what the guard gives the policy about the registry's
// launcher verbs: the verbs and their aliases (verbs), and each alias's
// verb (aliases).
type policyLaunch struct {
	verbs   []string
	aliases map[string]string
}

// launchVerbsOnce caches the registry's launcher verbs: the registry is
// compiled in, so the list never changes while the process runs.
var launchVerbsOnce = sync.OnceValue(func() policyLaunch {
	p := policyLaunch{aliases: map[string]string{}}
	for _, tool := range integration.Tools() {
		c, ok := integration.For(tool)
		if !ok || c.Handoff.Launch == nil || c.Handoff.Launch.Subcommand == "" {
			continue
		}
		l := c.Handoff.Launch
		p.verbs = append(p.verbs, l.Subcommand)
		for _, a := range l.Aliases {
			p.verbs = append(p.verbs, a)
			p.aliases[a] = l.Subcommand
		}
	}
	slices.Sort(p.verbs)
	p.verbs = slices.Compact(p.verbs)
	return p
})

// launchVerbsForPolicy is the R-168 launcher verb list (lane cli-2): every
// `observer <verb>` the integration registry declares a terminal launch
// for, its one owner, and each of the verb's aliases (`observer agy`, lane
// SANDHOLD-P5-CLI round 8). Rows that are no longer advertised keep their
// verb here, since the CLI may still run it. TestLaunchVerbsForPolicyMatchRegistry
// pins it to the registry.
func launchVerbsForPolicy() []string { return slices.Clone(launchVerbsOnce().verbs) }

// launchVerbAliasesForPolicy maps each alias in launchVerbsForPolicy to its
// verb (LaunchSpec.Aliases, the registry the one owner; round 9 N2), so an
// alias reads its verb's flags in the policy.
func launchVerbAliasesForPolicy() map[string]string { return maps.Clone(launchVerbsOnce().aliases) }
