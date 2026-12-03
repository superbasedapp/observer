package availcompose

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// TestOrgComponentsArePerOrgOffers: every per-org component is a catalog row
// an envelope may open to named orgs in pooled (ReachPooledOffer) and is not
// core. Its default is the launch floor's: org.security stays off unless
// staff turn it on (SR-17); org.aigateway is on for every org (lane AIGW-A).
func TestOrgComponentsArePerOrgOffers(t *testing.T) {
	t.Parallel()
	if len(OrgComponents()) != len(orgComponentIDs) {
		t.Fatalf("OrgComponents() = %v, table %v: an id is not in the catalog", OrgComponents(), orgComponentIDs)
	}
	for _, id := range orgComponentIDs {
		c, ok := components.Get(id)
		if !ok {
			t.Fatalf("%s is not in the catalog", id)
		}
		if c.Class == components.ClassCore || !c.Reach.Has(components.ReachPooledOffer) {
			t.Errorf("%s: class %s reach %s; a per-org component must be offerable in pooled", id, c.Class, c.Reach)
		}
	}
	wantDefault := map[string]bool{"org.security": false, "org.aigateway": true}
	for _, c := range OrgComponents() {
		want, ok := wantDefault[c.ID]
		if !ok {
			t.Errorf("%s: no expected default; add it here", c.ID)
			continue
		}
		if c.DefaultOn != want || onFloor(c.ID) != want {
			t.Errorf("%s: DefaultOn %v, on the floor %v, want %v", c.ID, c.DefaultOn, onFloor(c.ID), want)
		}
	}
}

func TestOffered(t *testing.T) {
	t.Parallel()
	named := &pc.AvailabilityBody{IssuedAt: rowCheckTime, Components: []pc.ComponentAvailability{
		{Component: "org.security", Reach: pc.ReachNamed, Orgs: []string{orgA}, Reason: "r", Author: "staff:a"},
	}}
	off := &pc.AvailabilityBody{IssuedAt: rowCheckTime, Components: []pc.ComponentAvailability{
		{Component: "org.security", Reach: pc.ReachOff, Reason: "r", Author: "staff:a"},
	}}
	cohort := &pc.AvailabilityBody{IssuedAt: rowCheckTime, Components: []pc.ComponentAvailability{
		{Component: "org.security", Reach: pc.ReachCohort, Cohort: "ring-1", Reason: "r", Author: "staff:a"},
	}}
	empty := &pc.AvailabilityBody{IssuedAt: rowCheckTime}
	denied := &pc.AvailabilityBody{IssuedAt: rowCheckTime, Components: []pc.ComponentAvailability{
		{Component: "org.aigateway", Reach: pc.ReachExcept, Orgs: []string{orgA}, Reason: "r", Author: "staff:a"},
	}}
	cases := []struct {
		name string
		body *pc.AvailabilityBody
		org  string
		comp string
		want bool
	}{
		{"named, the org", named, orgA, "org.security", true},
		{"named, another org", named, orgB, "org.security", false},
		{"off", off, orgA, "org.security", false},
		{"cohort (membership is the host's)", cohort, orgA, "org.security", false},
		{"no row: floor (off)", empty, orgA, "org.security", false},
		{"no envelope: floor (off)", nil, orgA, "org.security", false},
		{"no envelope: a launch-open component", nil, orgA, "org.vendorconn", true},
		{"no envelope: the AI gateway is on the floor", nil, orgA, "org.aigateway", true},
		{"no row: the AI gateway is on the floor", empty, orgA, "org.aigateway", true},
		{"except: the denied org", denied, orgA, "org.aigateway", false},
		{"except: another org", denied, orgB, "org.aigateway", true},
		{"unknown component", named, orgA, "no.such", false},
	}
	for _, c := range cases {
		if got := Offered(c.body, c.comp, c.org); got != c.want {
			t.Errorf("%s: Offered = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestToggleTable: one case per toggle rule row, plus the refusals.
func TestToggleTable(t *testing.T) {
	t.Parallel()
	namedA := []byte(`{"reach":"named","orgs":["` + orgA + `"]}`)
	namedAB := []byte(`{"reach":"named","orgs":["` + orgB + `","` + orgA + `"]}`) // sorted: orgB < orgA
	cases := []struct {
		name    string
		current []byte
		org     string
		on      bool
		changed bool
		want    string // the value written ("" = removed)
		err     string
	}{
		{"no row, on", nil, orgA, true, true, string(namedA), ""},
		{"no row, off", nil, orgA, false, false, "", ""},
		{"named, on, add", namedA, orgB, true, true, string(namedAB), ""},
		{"named, on, already", namedA, orgA, true, false, string(namedA), ""},
		{"named, off, remove one", namedAB, orgB, false, true, string(namedA), ""},
		{"named, off, the last", namedA, orgA, false, true, "", ""},
		{"named, off, not listed", namedA, orgB, false, false, string(namedA), ""},
		{"off, on", []byte(`{"reach":"off"}`), orgA, true, true, string(namedA), ""},
		{"off, off", []byte(`{"reach":"off"}`), orgA, false, false, `{"reach":"off"}`, ""},
		{"stage default, on", []byte(`{"reach":"stage-default"}`), orgA, true, true, string(namedA), ""},
		{"stage default, off", []byte(`{"reach":"stage-default"}`), orgA, false, false, `{"reach":"stage-default"}`, ""},
		{"except (off for every org here), on", []byte(`{"reach":"except","orgs":["` + orgB + `"]}`), orgA, true, true, string(namedA), ""},
		{"except (off for every org here), off", []byte(`{"reach":"except","orgs":["` + orgB + `"]}`), orgA, false, false, `{"reach":"except","orgs":["` + orgB + `"]}`, ""},
		{"cohort, on", []byte(`{"reach":"cohort","cohort":"ring-1"}`), orgA, true, false, "", "cohort"},
		{"cohort, off", []byte(`{"reach":"cohort","cohort":"ring-1"}`), orgA, false, false, "", "cohort"},
		{"unreadable row", []byte(`{"reach":"named","bogus":1}`), orgA, true, false, "", "does not decode"},
		{"unknown reach", []byte(`{"reach":"sometimes"}`), orgA, true, false, "", "unknown reach"},
		{"bad org id", nil, "acme", true, false, "", "not an org id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := Toggle("org.security", c.current, c.org, c.on)
			if c.err != "" {
				if err == nil || !errors.Is(err, ErrToggle) || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("Toggle err = %v, want ErrToggle naming %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Changed != c.changed {
				t.Errorf("Changed = %v, want %v", got.Changed, c.changed)
			}
			if string(got.Value) != c.want {
				t.Errorf("Value = %s, want %s", got.Value, c.want)
			}
			if got.Changed && got.Value != nil {
				if err := ValidateInput(SectionComponents, "org.security", got.Value); err != nil {
					t.Errorf("the toggled value does not validate: %v", err)
				}
			}
			// The written state is the one asked for.
			if got.Changed && InputOffered("org.security", got.Value, c.org) != c.on {
				t.Errorf("after the toggle the input offers %v to the org, want %v", !c.on, c.on)
			}
		})
	}
	if _, err := Toggle("org.digest", nil, orgA, true); !errors.Is(err, ErrToggle) {
		t.Errorf("a component outside the per-org table: %v", err)
	}
}

// TestToggleTableDefaultOn: one case per toggle rule row of a component on
// the launch floor (org.aigateway, lane AIGW-A): off is a deny-list entry
// (with the except reach on; TestToggleRefusesExceptWhileOff covers it off).
func TestToggleTableDefaultOn(t *testing.T) {
	t.Parallel()
	const comp = "org.aigateway"
	exceptA := `{"reach":"except","orgs":["` + orgA + `"]}`
	exceptAB := `{"reach":"except","orgs":["` + orgB + `","` + orgA + `"]}` // sorted: orgB < orgA
	namedA := `{"reach":"named","orgs":["` + orgA + `"]}`
	namedAB := `{"reach":"named","orgs":["` + orgB + `","` + orgA + `"]}`
	cases := []struct {
		name    string
		current string // "" = no row
		org     string
		on      bool
		changed bool
		want    string // the value written ("" = removed)
		err     string
	}{
		{"no row, on", "", orgA, true, false, "", ""},
		{"no row, off: deny", "", orgA, false, true, exceptA, ""},
		{"stage default, on", `{"reach":"stage-default"}`, orgA, true, false, `{"reach":"stage-default"}`, ""},
		{"stage default, off: deny", `{"reach":"stage-default"}`, orgA, false, true, exceptA, ""},
		{"except, off, add", exceptA, orgB, false, true, exceptAB, ""},
		{"except, off, already", exceptA, orgA, false, false, exceptA, ""},
		{"except, on, remove one", exceptAB, orgB, true, true, exceptA, ""},
		{"except, on, the last: the row goes", exceptA, orgA, true, true, "", ""},
		{"except, on, not listed", exceptA, orgB, true, false, exceptA, ""},
		// L-453: a named row (the pre-roll beta list) reads as the floor, so
		// every org is already on, and off for one org replaces it with a
		// deny list; never a named allow list.
		{"named (the beta list), on, not listed: already on", namedA, orgB, true, false, namedA, ""},
		{"named, on, listed: already on", namedAB, orgA, true, false, namedAB, ""},
		{"named, off, listed: deny", namedAB, orgB, false, true, `{"reach":"except","orgs":["` + orgB + `"]}`, ""},
		{"named, off, not listed: deny", namedA, orgB, false, true, `{"reach":"except","orgs":["` + orgB + `"]}`, ""},
		{"off, on: refused, never one org alone", `{"reach":"off"}`, orgA, true, false, "", "never opened to one org alone"},
		{"off, off", `{"reach":"off"}`, orgA, false, false, `{"reach":"off"}`, ""},
		{"cohort, off", `{"reach":"cohort","cohort":"ring-1"}`, orgA, false, false, "", "cohort"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var current []byte
			if c.current != "" {
				current = []byte(c.current)
			}
			got, err := ToggleWith(comp, current, c.org, c.on, Options{ExceptReach: true})
			if c.err != "" {
				if err == nil || !errors.Is(err, ErrToggle) || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("Toggle err = %v, want ErrToggle naming %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Changed != c.changed {
				t.Errorf("Changed = %v, want %v", got.Changed, c.changed)
			}
			if string(got.Value) != c.want {
				t.Errorf("Value = %s, want %s", got.Value, c.want)
			}
			if got.Changed && got.Value != nil {
				if err := ValidateInput(SectionComponents, comp, got.Value); err != nil {
					t.Errorf("the toggled value does not validate: %v", err)
				}
			}
			// The written state is the one asked for, and no other org moves.
			if got.Changed {
				if InputOffered(comp, got.Value, c.org) != c.on {
					t.Errorf("after the toggle the input offers %v to the org, want %v", !c.on, c.on)
				}
				other := orgB
				if c.org == orgB {
					other = orgA
				}
				if InputOffered(comp, got.Value, other) != InputOffered(comp, current, other) {
					t.Errorf("the toggle for %s moved %s", c.org, other)
				}
			}
		})
	}
}

// TestFloorOrgComponentsAreDefaultOnForAll (L-453): every per-org component
// on the launch floor is one a host reads a named row of as the floor, so
// the toggle table's deny-only floor rows and the host's evaluation agree.
func TestFloorOrgComponentsAreDefaultOnForAll(t *testing.T) {
	t.Parallel()
	for _, c := range OrgComponents() {
		if c.DefaultOn != components.DefaultOnForAll(c.ID) {
			t.Errorf("%s: on the floor %v, default-on for all %v", c.ID, c.DefaultOn, components.DefaultOnForAll(c.ID))
		}
	}
}

// TestToggleNeverNamesAFloorComponent (L-453): for every stored reach, org
// and wanted state, toggling a component on the launch floor never writes a
// named allow list, with the except reach on or off.
func TestToggleNeverNamesAFloorComponent(t *testing.T) {
	t.Parallel()
	stored := []string{
		"",
		`{"reach":"stage-default"}`, `{"reach":"off"}`,
		`{"reach":"named","orgs":["` + orgA + `"]}`,
		`{"reach":"named","orgs":["` + orgB + `","` + orgA + `"]}`,
		`{"reach":"except","orgs":["` + orgA + `"]}`,
		`{"reach":"except","orgs":["` + orgB + `","` + orgA + `"]}`,
	}
	for _, c := range OrgComponents() {
		if !c.DefaultOn {
			continue
		}
		for _, cur := range stored {
			var current []byte
			if cur != "" {
				current = []byte(cur)
			}
			for _, org := range []string{orgA, orgB} {
				for _, on := range []bool{true, false} {
					for _, except := range []bool{true, false} {
						got, err := ToggleWith(c.ID, current, org, on, Options{ExceptReach: except})
						if err != nil || !got.Changed || got.Value == nil {
							continue
						}
						var v reachValue
						if derr := decodeStrict(got.Value, &v); derr != nil || v.Reach == pc.ReachNamed || v.Reach == pc.ReachOff {
							t.Errorf("%s from %s, org %s on=%v except=%v wrote %s", c.ID, cur, org, on, except, got.Value)
						}
					}
				}
			}
		}
	}
}

// TestToggleRulesCoverEveryReach: every reach (and no row) has a rule for
// on and off, on and off the floor.
func TestToggleRulesCoverEveryReach(t *testing.T) {
	t.Parallel()
	for _, r := range append([]pc.Reach{""}, pc.KnownReaches()...) {
		for _, on := range []bool{true, false} {
			for _, floor := range []bool{true, false} {
				if _, ok := toggleRuleFor(r, on, floor); !ok {
					t.Errorf("no toggle rule for reach %q on=%v floor=%v", r, on, floor)
				}
			}
		}
	}
}

func TestInputOffered(t *testing.T) {
	t.Parallel()
	v, _ := json.Marshal(map[string]any{"reach": "named", "orgs": []string{orgA}})
	if !InputOffered("org.security", v, orgA) || InputOffered("org.security", v, orgB) {
		t.Error("named input offered wrongly")
	}
	if InputOffered("org.security", nil, orgA) {
		t.Error("no row offered org.security (it is not on the floor)")
	}
	if !InputOffered("org.aigateway", nil, orgA) {
		t.Error("no row did not offer org.aigateway (it is on the floor)")
	}
	if InputOffered("org.security", []byte(`{"reach":"bogus"}`), orgA) {
		t.Error("an invalid row offered the component")
	}
}
