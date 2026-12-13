package sandboxsetup

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// todoVerbs are the imperatives a prerequisite's Todo may open with. A new
// verb is one more entry here: the test exists so a Todo cannot slip back to
// a condition ("The backend's module selected"), which is what the set-up
// list printed after "next:" before v1.49.2 (N11).
var todoVerbs = map[string]bool{
	"Allow": true, "Choose": true, "Connect": true, "Fetch": true, "Get": true,
	"Give": true, "Import": true, "Install": true, "Pull": true, "Register": true,
	"Repair": true, "Run": true, "Select": true, "Set": true, "Sign": true,
	"Start": true, "Store": true, "Turn": true, "Update": true, "Upgrade": true,
	"Use": true,
}

// TestEveryPrereqHasATodo: every prerequisite, the table's and the generic
// ones, names itself as a step to take, distinct from its label.
func TestEveryPrereqHasATodo(t *testing.T) {
	all := append([]Prereq{}, prereqTable...)
	for _, p := range genericPrereqs {
		all = append(all, p)
	}
	for _, p := range all {
		switch {
		case p.Todo == "":
			t.Errorf("%s: no Todo", p.ID)
			continue
		case p.Todo == p.Label:
			t.Errorf("%s: Todo repeats the label %q", p.ID, p.Label)
		case strings.HasSuffix(p.Todo, "."):
			t.Errorf("%s: Todo %q ends in a full stop (the surfaces add their own)", p.ID, p.Todo)
		}
		verb, _, _ := strings.Cut(p.Todo, " ")
		if !todoVerbs[verb] {
			t.Errorf("%s: Todo %q does not open with an imperative (add the verb to todoVerbs if it is one)", p.ID, p.Todo)
		}
	}
}

// TestPlanStepCarriesTodo: a plan's steps carry their prerequisite's Todo,
// so the next step reads as a step on every surface.
func TestPlanStepCarriesTodo(t *testing.T) {
	in := base(t, sandboxbackend.BackendBwrap)
	in.ComponentSelected = false
	p := Build(in)
	if p.Next < 0 {
		t.Fatalf("plan has no next step: %+v", p)
	}
	next := p.Steps[p.Next]
	if next.Prereq != PrereqComponent || next.Todo != "Select the backend's module" {
		t.Errorf("next step = %q todo %q; want the component step as a step to take", next.Prereq, next.Todo)
	}
	for _, s := range p.Steps {
		if want, ok := Lookup(s.Prereq); ok && s.Todo != want.Todo {
			t.Errorf("%s: step todo %q, prerequisite todo %q", s.Prereq, s.Todo, want.Todo)
		}
	}
}
