package components

import "sort"

// retiredIDs are the component ids a release removed from the catalog, each
// with the release that removed it. An org's node.components policy, a
// managed ceiling file or a stored grant written before the removal may
// still name one: such an id matches nothing, and the readers that see it
// say it was retired instead of calling it unknown. The strict publish
// compile (internal/policyfam/nodecomponents) drops a retired id with a
// warning rather than refusing the body, so an org can re-publish a policy
// that names it. A retired id never comes back as a live row (Validate).
var retiredIDs = map[string]string{
	// The anonymous monthly totals (the opt-in aggregate rail): decisions
	// log L-476, operator ruling 2026-12-10.
	"egress.aggregate-share": "v1.49.1",
}

// Retired reports whether id names a component a release removed from the
// catalog, and the release that removed it.
func Retired(id string) (release string, ok bool) {
	release, ok = retiredIDs[id]
	return release, ok
}

// RetiredIDs returns every retired component id, sorted.
func RetiredIDs() []string {
	out := make([]string, 0, len(retiredIDs))
	for id := range retiredIDs {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
