package migrate

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
)

// TestEveryRetiredComponentIDLeavesTheLists pins that every component id
// the catalog retired (components.RetiredIDs) has an item-removal row for
// both [components] lists, so a local block that still names one is
// cleaned up and stops warning at every start (v1.49.2 D2-8). A newly
// retired id needs its own rows in a new step.
func TestEveryRetiredComponentIDLeavesTheLists(t *testing.T) {
	have := map[string]bool{}
	for _, st := range steps {
		for _, it := range st.items {
			have[dottedPath(it.path)+" "+it.value] = true
			if it.path[0] == "components" && selectionKey(it.selection) != selectionKey(componentsSelection) {
				t.Errorf("%s %s: a [components] removal must carry the components selection guard", dottedPath(it.path), it.value)
			}
		}
	}
	for _, id := range components.RetiredIDs() {
		for _, list := range []string{"components.add", "components.remove"} {
			if !have[list+" "+id] {
				t.Errorf("retired component %q has no removal row for %s", id, list)
			}
		}
	}
}
